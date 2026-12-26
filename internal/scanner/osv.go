package scanner

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/PromptGlass/scanner/internal/aitools"
)

// OSV asks osv.dev which advisories name a package. Only package names and versions are sent.
type OSV struct {
	Client *http.Client
	// Base is "https://api.osv.dev".
	Base string
}

// Query is one package to ask about. Without a version only advisories of every version count.
type Query struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
}

// Advisory is one public advisory that names a package.
type Advisory struct {
	ID string `json:"id"`
	// CVE is its CVE number, if it has one.
	CVE       string `json:"cve,omitempty"`
	Malicious bool   `json:"malicious,omitempty"`
	// Severity is critical, high, medium or low; empty when the advisory gives none.
	Severity string `json:"severity,omitempty"`
	FixedIn  string `json:"fixed_in,omitempty"`
	aliases  []string
}

const (
	maxAnswer  = 32 << 20
	maxBatch   = 500
	maxPages   = 10
	maxDetails = 300
	parallel   = 8
)

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

func (o OSV) call(ctx context.Context, method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, o.Base+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.Client.Do(req)
	if err != nil {
		return errors.New("osv.dev cannot be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("osv.dev answered %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return errors.New("osv.dev did not finish its answer")
	}
	if json.Unmarshal(raw, out) != nil {
		return errors.New("osv.dev's answer is not understood")
	}
	return nil
}

type batchQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version,omitempty"`
	PageToken string `json:"page_token,omitempty"`
}

// ids returns the advisories of each query, by id.
func (o OSV) ids(ctx context.Context, qs []Query) ([][]string, error) {
	out := make([][]string, len(qs))
	type open struct {
		at    int
		token string
	}
	var todo []open
	for i := range qs {
		todo = append(todo, open{at: i})
	}
	for page := 0; len(todo) > 0; page++ {
		if page == maxPages {
			return nil, errors.New("osv.dev has more advisories than are read")
		}
		var next []open
		for part := range slices.Chunk(todo, maxBatch) {
			var body struct {
				Queries []batchQuery `json:"queries"`
			}
			for _, t := range part {
				q := batchQuery{Version: qs[t.at].Version, PageToken: t.token}
				q.Package.Name, q.Package.Ecosystem = qs[t.at].Name, qs[t.at].Ecosystem
				body.Queries = append(body.Queries, q)
			}
			var ans struct {
				Results []struct {
					Vulns []struct {
						ID string `json:"id"`
					} `json:"vulns"`
					Next string `json:"next_page_token"`
				} `json:"results"`
			}
			if err := o.call(ctx, http.MethodPost, "/v1/querybatch", body, &ans); err != nil {
				return nil, err
			}
			if len(ans.Results) != len(part) {
				return nil, errors.New("osv.dev's answer is not understood")
			}
			for i, r := range ans.Results {
				at := part[i].at
				for _, v := range r.Vulns {
					// Without a version nearly every package has some old flaw. Only a malicious one matters then.
					if idRE.MatchString(v.ID) && (qs[at].Version != "" || strings.HasPrefix(v.ID, "MAL-")) {
						out[at] = append(out[at], v.ID)
					}
				}
				if r.Next != "" {
					next = append(next, open{at, r.Next})
				}
			}
		}
		todo = next
	}
	return out, nil
}

type event struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

// record is an advisory in the OSV format, as far as it is read.
type record struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Withdrawn string   `json:"withdrawn"`
	Specific  struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Versions []string `json:"versions"`
		Ranges   []struct {
			Type   string  `json:"type"`
			Events []event `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

var pypiName = regexp.MustCompile(`[-_.]+`)

func sameName(ecosystem, a, b string) bool {
	if ecosystem == "PyPI" {
		return strings.EqualFold(pypiName.ReplaceAllString(a, "-"), pypiName.ReplaceAllString(b, "-"))
	}
	return a == b
}

// of reads what the record says of a package. ok is false when it says nothing of it.
func (r record) of(q Query) (a Advisory, ok bool) {
	if r.Withdrawn != "" {
		return a, false
	}
	a = Advisory{ID: r.ID, Malicious: strings.HasPrefix(r.ID, "MAL-"), aliases: r.Aliases}
	for _, id := range append([]string{r.ID}, r.Aliases...) {
		if strings.HasPrefix(id, "CVE-") && idRE.MatchString(id) {
			a.CVE = id
			break
		}
	}
	switch strings.ToLower(r.Specific.Severity) {
	case "critical", "high", "low":
		a.Severity = strings.ToLower(r.Specific.Severity)
	case "moderate", "medium":
		a.Severity = "medium"
	}
	for _, af := range r.Affected {
		if af.Package.Ecosystem != q.Ecosystem || !sameName(q.Ecosystem, af.Package.Name, q.Name) {
			continue
		}
		for _, rg := range af.Ranges {
			if rg.Type == "GIT" {
				continue
			}
			whole := false
			for _, e := range rg.Events {
				whole = whole || e.Introduced == "0"
				if e.Fixed != "" && q.Version != "" && aitools.CompareVersions(e.Fixed, q.Version) > 0 &&
					(a.FixedIn == "" || aitools.CompareVersions(e.Fixed, a.FixedIn) < 0) && idRE.MatchString(e.Fixed) {
					a.FixedIn = e.Fixed
				}
			}
			// Every version: from the first on, and nothing ends it.
			if whole && !slices.ContainsFunc(rg.Events, func(e event) bool { return e.Fixed != "" || e.LastAffected != "" }) {
				ok = true
			}
		}
	}
	// With a version osv.dev itself has compared it.
	return a, ok || q.Version != ""
}

// Look returns the advisories of each query, the worst first; one flaw reported by several sources once.
func (o OSV) Look(ctx context.Context, qs []Query) ([][]Advisory, error) {
	out := make([][]Advisory, len(qs))
	if len(qs) == 0 {
		return out, nil
	}
	ids, err := o.ids(ctx, qs)
	if err != nil {
		return nil, err
	}
	var all []string
	for _, l := range ids {
		all = append(all, l...)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	if len(all) > maxDetails {
		return nil, errors.New("osv.dev has more advisories than are read")
	}
	records, errs := make([]record, len(all)), make([]error, len(all))
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallel)
	for i, id := range all {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			errs[i] = o.call(ctx, http.MethodGet, "/v1/vulns/"+id, nil, &records[i])
			if errs[i] == nil && records[i].ID != id {
				errs[i] = errors.New("osv.dev's answer is not understood")
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, errs[slices.IndexFunc(errs, func(e error) bool { return e != nil })]
	}
	for i, l := range ids {
		var found []Advisory
		for _, id := range l {
			at, _ := slices.BinarySearch(all, id)
			if a, ok := records[at].of(qs[i]); ok {
				found = append(found, a)
			}
		}
		out[i] = merge(found)
	}
	return out, nil
}

// merge makes one of the reports of one flaw (GHSA-… and PYSEC-… of one CVE), keeping the most each says.
func merge(list []Advisory) []Advisory {
	slices.SortStableFunc(list, func(a, b Advisory) int { return cmp.Or(rank(a)-rank(b), cmp.Compare(a.ID, b.ID)) })
	var out []Advisory
	for _, a := range list {
		i := slices.IndexFunc(out, func(b Advisory) bool {
			return a.Malicious == b.Malicious && (a.CVE != "" && a.CVE == b.CVE || slices.Contains(b.aliases, a.ID) || slices.Contains(a.aliases, b.ID))
		})
		if i < 0 {
			out = append(out, a)
			continue
		}
		out[i].CVE = cmp.Or(out[i].CVE, a.CVE)
		out[i].FixedIn = cmp.Or(out[i].FixedIn, a.FixedIn)
	}
	return out
}

func rank(a Advisory) int { return slices.Index(Levels, a.level()) }

func (a Advisory) level() string {
	if a.Malicious {
		return LevelCritical
	}
	return cmp.Or(a.Severity, LevelMedium) // one that is not rated is looked at
}
