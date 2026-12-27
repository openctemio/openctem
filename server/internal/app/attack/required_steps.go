package attack

// The steps every known route to a target needs: the dominators of the target
// in the movement graph, seen from one virtual root (the internet) that leads
// to every public asset. A dominator lies on every route, so it lies on the
// shortest one too, and marking the hops of the chain is the whole answer.
//
// The dominator tree is built with the iterative algorithm of Cooper, Harvey
// and Kennedy ("A Simple, Fast Dominance Algorithm"): a few passes over the
// edges in reverse postorder.
// Design: server/docs/architecture/attack-paths.md, Required steps.

// internetID is the virtual root. Asset ids are never empty.
const internetID = ""

// dominators returns the nearest step every route needs, for each asset the
// internet reaches; internetID when no single asset is needed. Following it up
// to internetID gives all of them. starts are the public assets.
func dominators(starts []string, adj map[string][]string) map[string]string {
	next := func(v string) []string {
		if v == internetID {
			return starts
		}
		return adj[v]
	}
	order, number := postorder(next)

	pred := make([][]int32, len(order))
	for i, v := range order {
		for _, w := range next(v) {
			pred[number[w]] = append(pred[number[w]], int32(i)) //nolint:gosec // an index of order
		}
	}

	// up[i] is the dominator of order[i] found so far; numbers grow towards the
	// root, which comes last and dominates itself.
	root := int32(len(order) - 1) //nolint:gosec // an index of order
	const unknown = int32(-1)
	up := make([]int32, len(order))
	for i := range up {
		up[i] = unknown
	}
	up[root] = root
	meet := func(a, b int32) int32 {
		for a != b {
			for a < b {
				a = up[a]
			}
			for b < a {
				b = up[b]
			}
		}
		return a
	}
	for changed := true; changed; {
		changed = false
		for i := root - 1; i >= 0; i-- {
			best := unknown
			for _, p := range pred[i] {
				switch {
				case up[p] == unknown:
				case best == unknown:
					best = p
				default:
					best = meet(p, best)
				}
			}
			if up[i] != best {
				up[i], changed = best, true
			}
		}
	}

	out := make(map[string]string, len(order))
	for i, v := range order[:root] {
		out[v] = order[up[i]]
	}
	return out
}

// postorder walks the graph depth first from the internet, without recursion
// (a chain of assets can be long), and returns the reached assets in postorder
// and the place of each in it.
func postorder(next func(string) []string) (order []string, number map[string]int32) {
	type frame struct {
		id   string
		edge int
	}
	number = map[string]int32{}
	seen := map[string]bool{internetID: true}
	stack := []frame{{id: internetID}}
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if out := next(top.id); top.edge < len(out) {
			w := out[top.edge]
			top.edge++
			if !seen[w] {
				seen[w] = true
				stack = append(stack, frame{id: w})
			}
			continue
		}
		number[top.id] = int32(len(order)) //nolint:gosec // bounded by the assets of one tenant
		order = append(order, top.id)
		stack = stack[:len(stack)-1]
	}
	return order, number
}

// markRequired sets Required on the hops of ch that every route to its target
// needs. up is the result of dominators.
func markRequired(ch *ExposureChain, up map[string]string) {
	at := len(ch.Hops) - 2 // the target itself is not a step to it
	for step := up[ch.TargetID]; step != internetID; step = up[step] {
		for ch.Hops[at].AssetID != step {
			at--
		}
		ch.Hops[at].Required = true
	}
}
