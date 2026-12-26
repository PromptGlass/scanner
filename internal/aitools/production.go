package aitools

// This program is given no list of production systems, so the checks that need one find nothing.

// ProductionList is the list of production systems: none.
type ProductionList struct{}

type matcher struct{}

type productionRef struct{}

func newMatcher(ProductionList) *matcher { return nil }

func (m *matcher) empty() bool { return true }

func (m *matcher) references([]value, *checker) []productionRef { return nil }

func (m *matcher) productionFindings(string, string, []pair, []productionRef, []string) []Finding {
	return nil
}

func (m *matcher) scanMCPProduction([]server, *checker) []Finding { return nil }
