#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

struct PathMetrics {
    int cost;
    int hops;
    int reachable;
    int cycles;
    int maxDepth;
    uint32_t edgeMask;
};

/* Polymorphic RuleNode hierarchy (virtual dispatch + composite tree recursion) */
class RuleNode {
public:
    virtual ~RuleNode() = default;
    virtual int evaluate(const PathMetrics &m) const = 0;
    virtual int weight() const = 0;
    virtual const char *kindName() const = 0;
};

class ThresholdRule : public RuleNode {
    int mode_;
    int limit_;
    int bonus_;
public:
    ThresholdRule(int mode, int limit, int bonus)
        : mode_(mode), limit_(limit), bonus_(bonus) {}

    int evaluate(const PathMetrics &m) const override {
        int metric = 0;
        switch (mode_) {
            case 0: metric = m.cost; break;
            case 1: metric = m.hops; break;
            case 2: metric = m.cycles; break;
            default: metric = m.reachable; break;
        }
        if (metric <= limit_) {
            return bonus_ + (limit_ - metric) * 3;
        }
        return -bonus_ - (metric - limit_) * 5;
    }

    int weight() const override { return bonus_ > 0 ? bonus_ : 1; }
    const char *kindName() const override { return "THRESHOLD"; }
};

class RangeRule : public RuleNode {
    int low_;
    int high_;
    int factor_;
public:
    RangeRule(int low, int high, int factor)
        : low_(low), high_(high), factor_(factor) {}

    int evaluate(const PathMetrics &m) const override {
        int probe = m.cost + m.hops * 4;
        if (probe < low_) {
            return (low_ - probe) * (-factor_);
        }
        if (probe > high_) {
            return (probe - high_) * (-factor_ * 2);
        }
        return factor_ * 10 + (m.maxDepth * 2);
    }

    int weight() const override { return factor_ * 2; }
    const char *kindName() const override { return "RANGE"; }
};

class CompositeAndRule : public RuleNode {
    std::vector<std::unique_ptr<RuleNode>> children_;
public:
    void add(std::unique_ptr<RuleNode> node) {
        children_.push_back(std::move(node));
    }

    int evaluate(const PathMetrics &m) const override {
        int acc = 0;
        int negativeCount = 0;
        for (const auto &child : children_) {
            int score = child->evaluate(m);
            acc += score;
            if (score < 0) {
                negativeCount++;
            }
        }
        if (negativeCount >= 2) {
            acc -= 25 * negativeCount;
        }
        return acc;
    }

    int weight() const override {
        int total = 0;
        for (const auto &child : children_) {
            total += child->weight();
        }
        return total;
    }

    const char *kindName() const override { return "AND"; }
};

class CompositeXorRule : public RuleNode {
    std::unique_ptr<RuleNode> left_;
    std::unique_ptr<RuleNode> right_;
    int tiePenalty_;
public:
    CompositeXorRule(std::unique_ptr<RuleNode> left, std::unique_ptr<RuleNode> right, int tiePenalty)
        : left_(std::move(left)), right_(std::move(right)), tiePenalty_(tiePenalty) {}

    int evaluate(const PathMetrics &m) const override {
        int a = left_->evaluate(m);
        int b = right_->evaluate(m);
        bool aPos = (a >= 0);
        bool bPos = (b >= 0);
        if (aPos != bPos) {
            return (a > b ? a : b) + 15;
        }
        if (aPos && bPos) {
            return (a + b) / 2 - tiePenalty_;
        }
        return a + b - tiePenalty_ * 2;
    }

    int weight() const override {
        return left_->weight() + right_->weight() + tiePenalty_;
    }

    const char *kindName() const override { return "XOR"; }
};

struct Edge {
    int to;
    int weight;
    uint8_t flags;
};

/* Weighted directed GraphPlanner with relaxation + recursive DFS cycle analysis */
class GraphPlanner {
    int n_;
    std::vector<std::vector<Edge>> adj_;

    void dfsVisit(
        int u,
        int depth,
        uint8_t requiredFlag,
        std::vector<int> &color,
        int &reachable,
        int &cycles,
        int &maxDepth,
        uint32_t &edgeMask
    ) const {
        color[u] = 1;
        reachable++;
        if (depth > maxDepth) {
            maxDepth = depth;
        }
        for (const auto &e : adj_[u]) {
            if (requiredFlag != 0 && (e.flags & requiredFlag) == 0) {
                continue;
            }
            edgeMask |= (1u << (e.flags & 7u));
            if (color[e.to] == 0) {
                dfsVisit(e.to, depth + 1, requiredFlag, color, reachable, cycles, maxDepth, edgeMask);
            } else if (color[e.to] == 1) {
                cycles++;
            }
        }
        color[u] = 2;
    }

    void dfsInspect(
        int start,
        uint8_t requiredFlag,
        int &reachable,
        int &cycles,
        int &maxDepth,
        uint32_t &edgeMask
    ) const {
        std::vector<int> color(static_cast<size_t>(n_), 0);
        reachable = 0;
        cycles = 0;
        maxDepth = 0;
        edgeMask = 0u;
        if (start >= 0 && start < n_) {
            dfsVisit(start, 0, requiredFlag, color, reachable, cycles, maxDepth, edgeMask);
        }
    }

    void computeShortestPath(
        int start,
        int target,
        uint8_t requiredFlag,
        int &outCost,
        int &outHops
    ) const {
        const int INF = 100000000;
        std::vector<int> dist(static_cast<size_t>(n_), INF);
        std::vector<int> hops(static_cast<size_t>(n_), 0);
        dist[start] = 0;

        for (int iter = 0; iter < n_ - 1; ++iter) {
            bool changed = false;
            for (int u = 0; u < n_; ++u) {
                if (dist[u] >= INF) continue;
                for (const auto &e : adj_[u]) {
                    if (requiredFlag != 0 && (e.flags & requiredFlag) == 0) {
                        continue;
                    }
                    int cand = dist[u] + e.weight;
                    int candHops = hops[u] + 1;
                    if (cand < dist[e.to] || (cand == dist[e.to] && candHops < hops[e.to])) {
                        dist[e.to] = cand;
                        hops[e.to] = candHops;
                        changed = true;
                    }
                }
            }
            if (!changed) break;
        }

        if (dist[target] >= INF) {
            outCost = -1;
            outHops = -1;
        } else {
            outCost = dist[target];
            outHops = hops[target];
        }
    }

public:
    explicit GraphPlanner(int nodeCount) : n_(nodeCount), adj_(static_cast<size_t>(nodeCount)) {}

    void addEdge(int from, int to, int weight, uint8_t flags) {
        if (from >= 0 && from < n_ && to >= 0 && to < n_) {
            adj_[from].push_back(Edge{to, weight, flags});
        }
    }

    PathMetrics analyzeRoute(int start, int target, uint8_t requiredFlag) const {
        PathMetrics m{0, 0, 0, 0, 0, 0u};
        computeShortestPath(start, target, requiredFlag, m.cost, m.hops);
        dfsInspect(start, requiredFlag, m.reachable, m.cycles, m.maxDepth, m.edgeMask);
        return m;
    }
};

static uint32_t fnv1aUpdate(uint32_t hash, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        uint8_t octet = static_cast<uint8_t>((value >> (i * 8)) & 0xFFu);
        hash ^= static_cast<uint32_t>(octet);
        hash *= 0x01000193u;
    }
    return hash;
}

static uint32_t digestRoute(const PathMetrics &m, int ruleScore, const char *tier) {
    uint32_t h = 0x811C9DC5u;
    h = fnv1aUpdate(h, static_cast<uint32_t>(m.cost));
    h = fnv1aUpdate(h, static_cast<uint32_t>(m.hops));
    h = fnv1aUpdate(h, static_cast<uint32_t>(m.reachable));
    h = fnv1aUpdate(h, static_cast<uint32_t>(m.cycles));
    h = fnv1aUpdate(h, static_cast<uint32_t>(ruleScore));
    h = fnv1aUpdate(h, m.edgeMask);
    for (const char *p = tier; *p != '\0'; ++p) {
        h ^= static_cast<uint32_t>(static_cast<unsigned char>(*p));
        h *= 0x01000193u;
    }
    return h;
}

static const char *classifyRiskTier(const PathMetrics &m, int ruleScore, int policyMode) {
    if (m.cost < 0) {
        return "CRITICAL";
    }
    int bucket = 0;
    if (ruleScore >= 40) bucket = 0;
    else if (ruleScore >= 10) bucket = 1;
    else if (ruleScore >= -20) bucket = 2;
    else bucket = 3;

    switch (policyMode) {
        case 0:
            switch (bucket) {
                case 0: return (m.cycles == 0) ? "LOW" : "GUARDED";
                case 1: return (m.hops <= 4) ? "GUARDED" : "ELEVATED";
                case 2: return "ELEVATED";
                default: return "HIGH";
            }
        case 1:
            switch (bucket) {
                case 0: return (m.cycles <= 1) ? "LOW" : "ELEVATED";
                case 1: return "ELEVATED";
                case 2: return "HIGH";
                default: return "CRITICAL";
            }
        default:
            if (m.cycles > 1 || ruleScore < -40) return "CRITICAL";
            return (bucket <= 1) ? "GUARDED" : "HIGH";
    }
}

static std::unique_ptr<RuleNode> buildPolicyTree(int profile) {
    auto root = std::make_unique<CompositeAndRule>();
    root->add(std::make_unique<ThresholdRule>(0, profile == 1 ? 25 : 40, 20));
    root->add(std::make_unique<ThresholdRule>(2, profile == 2 ? 0 : 1, 15));

    auto left = std::make_unique<RangeRule>(10, 55, 3);
    auto right = std::make_unique<ThresholdRule>(1, 3, 12);
    root->add(std::make_unique<CompositeXorRule>(std::move(left), std::move(right), 6));
    return root;
}

static void evaluateDeploymentPlan(
    int caseId,
    const GraphPlanner &planner,
    int start,
    int target,
    uint8_t flagFilter,
    int policyProfile
) {
    PathMetrics metrics = planner.analyzeRoute(start, target, flagFilter);
    std::unique_ptr<RuleNode> policy = buildPolicyTree(policyProfile);
    int ruleScore = policy->evaluate(metrics) + (policy->weight() % 7);
    const char *tier = classifyRiskTier(metrics, ruleScore, policyProfile);
    uint32_t hash = digestRoute(metrics, ruleScore, tier);

    std::printf(
        "CASE=%d REACH=%d COST=%d HOPS=%d RULE=%d TIER=%s HASH=0x%08X\n",
        caseId,
        metrics.reachable,
        metrics.cost,
        metrics.hops,
        ruleScore,
        tier,
        hash
    );
}

static void runCase(int id, const GraphPlanner &g) {
    switch (id) {
        case 1: evaluateDeploymentPlan(1, g, 0, 5, 0x01u, 0); break;
        case 2: evaluateDeploymentPlan(2, g, 0, 6, 0x00u, 1); break;
        case 3: evaluateDeploymentPlan(3, g, 1, 7, 0x02u, 2); break;
        case 4: evaluateDeploymentPlan(4, g, 2, 7, 0x04u, 0); break;
        case 5: evaluateDeploymentPlan(5, g, 0, 7, 0x01u, 1); break;
        case 6: evaluateDeploymentPlan(6, g, 3, 6, 0x00u, 2); break;
        default: break;
    }
}

int main() {
    GraphPlanner planner(8);
    planner.addEdge(0, 1, 7, 0x03u);
    planner.addEdge(0, 2, 12, 0x05u);
    planner.addEdge(1, 3, 9, 0x03u);
    planner.addEdge(1, 4, 14, 0x01u);
    planner.addEdge(2, 4, 6, 0x07u);
    planner.addEdge(3, 5, 8, 0x03u);
    planner.addEdge(4, 5, 5, 0x05u);
    planner.addEdge(4, 1, 4, 0x02u);  /* cycle 1 -> 4 -> 1 */
    planner.addEdge(5, 6, 11, 0x07u);
    planner.addEdge(5, 7, 19, 0x01u);
    planner.addEdge(6, 7, 6, 0x06u);
    planner.addEdge(6, 3, 3, 0x02u);  /* cycle 3 -> 5 -> 6 -> 3 */

    for (int id = 1; id <= 6; ++id) {
        runCase(id, planner);
    }
    return 0;
}
