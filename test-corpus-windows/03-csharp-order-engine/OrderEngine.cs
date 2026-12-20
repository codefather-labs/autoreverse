using System;
using System.Collections.Generic;
using System.Globalization;

namespace AutoReverse.Bench.OrderEngine
{
    public enum OrderState
    {
        Draft = 0,
        Validated = 1,
        RiskHold = 2,
        Approved = 3,
        Fulfilled = 4,
        Rejected = 5
    }

    public enum CustomerTier
    {
        Standard = 0,
        Silver = 1,
        Gold = 2,
        Enterprise = 3
    }

    public sealed class BundleItem
    {
        public string Sku;
        public int UnitCents;
        public int Quantity;
        public bool Taxable;
        public bool Restricted;
        public List<BundleItem> Children;

        public BundleItem(string sku, int unitCents, int quantity, bool taxable, bool restricted)
        {
            Sku = sku;
            UnitCents = unitCents;
            Quantity = quantity;
            Taxable = taxable;
            Restricted = restricted;
            Children = new List<BundleItem>();
        }

        public void ComputeTreeTotals(int depth, out int grossCents, out int taxableCents, out int restrictedCount, out int maxDepth)
        {
            int selfGross = UnitCents * Quantity;
            int selfTaxable = Taxable ? selfGross : 0;
            int selfRestricted = Restricted ? Quantity : 0;
            int bestDepth = depth;

            if (Children.Count > 0)
            {
                int childGrossSum = 0;
                int childTaxableSum = 0;
                int childRestrictedSum = 0;

                for (int i = 0; i < Children.Count; i++)
                {
                    int cg;
                    int ct;
                    int cr;
                    int cd;
                    Children[i].ComputeTreeTotals(depth + 1, out cg, out ct, out cr, out cd);
                    childGrossSum += cg;
                    childTaxableSum += ct;
                    childRestrictedSum += cr;
                    if (cd > bestDepth)
                    {
                        bestDepth = cd;
                    }
                }

                // Multi-level bundle synergy discount (5% per depth level, capped at 15%)
                int bundleDiscountPct = depth == 0 ? 5 : (depth == 1 ? 10 : 15);
                int bundleSave = (childGrossSum * bundleDiscountPct) / 100;
                selfGross += (childGrossSum - bundleSave);
                selfTaxable += (childTaxableSum - (childTaxableSum * bundleDiscountPct) / 100);
                selfRestricted += childRestrictedSum;
            }

            grossCents = selfGross;
            taxableCents = selfTaxable;
            restrictedCount = selfRestricted;
            maxDepth = bestDepth;
        }
    }

    public sealed class OrderRequest
    {
        public int OrderId;
        public CustomerTier Tier;
        public string RegionCode;
        public string CouponCode;
        public int AccountAgeDays;
        public int RecentOrders24h;
        public bool ManualOverride;
        public List<BundleItem> Items;

        public OrderRequest(
            int orderId,
            CustomerTier tier,
            string regionCode,
            string couponCode,
            int accountAgeDays,
            int recentOrders24h,
            bool manualOverride)
        {
            OrderId = orderId;
            Tier = tier;
            RegionCode = regionCode;
            CouponCode = couponCode;
            AccountAgeDays = accountAgeDays;
            RecentOrders24h = recentOrders24h;
            ManualOverride = manualOverride;
            Items = new List<BundleItem>();
        }
    }

    public interface IPricingPolicy
    {
        string PolicyName { get; }
        int ComputeDiscountCents(OrderRequest req, int subtotalCents, int itemDepth);
    }

    public interface IRiskCheck
    {
        int EvaluateRiskScore(OrderRequest req, int finalCents, int restrictedCount, int itemDepth);
    }

    public abstract class PricingPolicyBase : IPricingPolicy
    {
        public abstract string PolicyName { get; }

        public int ComputeDiscountCents(OrderRequest req, int subtotalCents, int itemDepth)
        {
            if (subtotalCents <= 0)
            {
                return 0;
            }
            int raw = ComputeRawDiscount(req, subtotalCents, itemDepth);
            int cap = (subtotalCents * 35) / 100;
            if (raw < 0) return 0;
            return raw > cap ? cap : raw;
        }

        protected abstract int ComputeRawDiscount(OrderRequest req, int subtotalCents, int itemDepth);
    }

    public sealed class TieredVolumePolicy : PricingPolicyBase
    {
        public override string PolicyName { get { return "TIERED_VOLUME"; } }

        protected override int ComputeRawDiscount(OrderRequest req, int subtotalCents, int itemDepth)
        {
            int pct = 0;
            switch (req.Tier)
            {
                case CustomerTier.Standard:
                    pct = subtotalCents >= 50000 ? 4 : 0;
                    break;
                case CustomerTier.Silver:
                    pct = subtotalCents >= 30000 ? 8 : 3;
                    break;
                case CustomerTier.Gold:
                    pct = subtotalCents >= 20000 ? 12 : 7;
                    break;
                case CustomerTier.Enterprise:
                    pct = subtotalCents >= 40000 ? 18 : 11;
                    break;
            }
            if (itemDepth >= 2)
            {
                pct += 2;
            }
            return (subtotalCents * pct) / 100;
        }
    }

    public sealed class LoyaltyCouponPolicy : PricingPolicyBase
    {
        public override string PolicyName { get { return "LOYALTY_COUPON"; } }

        protected override int ComputeRawDiscount(OrderRequest req, int subtotalCents, int itemDepth)
        {
            if (string.IsNullOrEmpty(req.CouponCode))
            {
                return 0;
            }
            int bonus = 0;
            if (req.CouponCode == "SAVE10")
            {
                bonus = (subtotalCents * 10) / 100;
            }
            else if (req.CouponCode == "VIP2500" && req.AccountAgeDays >= 90)
            {
                bonus = 2500;
            }
            else if (req.CouponCode == "ENT15" && req.Tier == CustomerTier.Enterprise)
            {
                bonus = (subtotalCents * 15) / 100;
            }
            if (req.AccountAgeDays >= 365 && bonus > 0)
            {
                bonus += 500;
            }
            return bonus;
        }
    }

    public sealed class RegionalPromoPolicy : PricingPolicyBase
    {
        public override string PolicyName { get { return "REGIONAL_PROMO"; } }

        protected override int ComputeRawDiscount(OrderRequest req, int subtotalCents, int itemDepth)
        {
            if (req.RegionCode == "EU" && subtotalCents >= 25000)
            {
                return 1200 + itemDepth * 150;
            }
            if (req.RegionCode == "APAC" && req.Tier >= CustomerTier.Silver)
            {
                return (subtotalCents * 6) / 100;
            }
            if (req.RegionCode == "US" && req.RecentOrders24h >= 2)
            {
                return 800;
            }
            return 0;
        }
    }

    public sealed class CompositeRiskCheck : IRiskCheck
    {
        public int EvaluateRiskScore(OrderRequest req, int finalCents, int restrictedCount, int itemDepth)
        {
            int score = 0;
            if (req.AccountAgeDays < 14)
            {
                score += 35;
            }
            else if (req.AccountAgeDays < 60)
            {
                score += 15;
            }

            if (req.RecentOrders24h >= 5)
            {
                score += 30;
            }
            else if (req.RecentOrders24h >= 3)
            {
                score += 12;
            }

            if (finalCents >= 100000)
            {
                score += 25;
            }
            else if (finalCents >= 50000)
            {
                score += 10;
            }

            if (restrictedCount > 0)
            {
                score += restrictedCount * 14;
            }
            if (itemDepth >= 2)
            {
                score += 5;
            }
            if (req.RegionCode == "HIGH_RISK")
            {
                score += 28;
            }
            if (req.Tier == CustomerTier.Enterprise && score >= 15)
            {
                score -= 15;
            }
            return score < 0 ? 0 : score;
        }
    }

    public sealed class RingLedger<T>
    {
        private readonly T[] _buffer;
        private int _head;
        private int _count;

        public RingLedger(int capacity)
        {
            _buffer = new T[capacity];
            _head = 0;
            _count = 0;
        }

        public int Count { get { return _count; } }

        public void Push(T entry)
        {
            _buffer[_head] = entry;
            _head = (_head + 1) % _buffer.Length;
            if (_count < _buffer.Length)
            {
                _count++;
            }
        }

        public TAcc Fold<TAcc>(TAcc seed, Func<TAcc, T, TAcc> folder)
        {
            TAcc acc = seed;
            int start = _count < _buffer.Length ? 0 : _head;
            for (int i = 0; i < _count; i++)
            {
                acc = folder(acc, _buffer[(start + i) % _buffer.Length]);
            }
            return acc;
        }
    }

    public sealed class OrderAuditEntry
    {
        public OrderState State;
        public int Code;
        public string Note;

        public OrderAuditEntry(OrderState state, int code, string note)
        {
            State = state;
            Code = code;
            Note = note;
        }
    }

    public static class Fnv1a
    {
        public static uint UpdateInt(uint hash, int value)
        {
            uint u = (uint)value;
            for (int i = 0; i < 4; i++)
            {
                hash ^= (u >> (i * 8)) & 0xFFu;
                hash *= 0x01000193u;
            }
            return hash;
        }

        public static uint UpdateString(uint hash, string text)
        {
            if (text == null) return hash;
            for (int i = 0; i < text.Length; i++)
            {
                hash ^= (uint)(text[i] & 0xFF);
                hash *= 0x01000193u;
            }
            return hash;
        }
    }

    public sealed class OrderResult
    {
        public int OrderId;
        public OrderState FinalState;
        public int SubtotalCents;
        public int TaxCents;
        public int FinalCents;
        public int RiskScore;
        public uint Digest;
    }

    public sealed class OrderProcessor
    {
        private readonly List<IPricingPolicy> _policies;
        private readonly IRiskCheck _riskCheck;

        public OrderProcessor(List<IPricingPolicy> policies, IRiskCheck riskCheck)
        {
            _policies = policies;
            _riskCheck = riskCheck;
        }

        private static int LookupTaxRateBps(string regionCode)
        {
            if (regionCode == "US") return 825;
            if (regionCode == "EU") return 2000;
            if (regionCode == "APAC") return 1000;
            if (regionCode == "HIGH_RISK") return 1500;
            return 500;
        }

        private OrderState AdvanceLifecycle(
            OrderRequest req,
            int subtotalCents,
            int riskScore,
            int restrictedCount,
            RingLedger<OrderAuditEntry> ledger)
        {
            OrderState state = OrderState.Draft;
            ledger.Push(new OrderAuditEntry(state, subtotalCents, "INIT"));

            for (int step = 0; step < 5; step++)
            {
                switch (state)
                {
                    case OrderState.Draft:
                        if (subtotalCents > 0 && req.Items.Count > 0)
                        {
                            state = OrderState.Validated;
                            ledger.Push(new OrderAuditEntry(state, req.Items.Count, "VALID"));
                        }
                        else
                        {
                            state = OrderState.Rejected;
                            ledger.Push(new OrderAuditEntry(state, -1, "EMPTY"));
                        }
                        break;

                    case OrderState.Validated:
                        if (riskScore >= 75)
                        {
                            state = OrderState.Rejected;
                            ledger.Push(new OrderAuditEntry(state, riskScore, "RISK_REJECT"));
                        }
                        else if (riskScore >= 40 || restrictedCount >= 3)
                        {
                            state = OrderState.RiskHold;
                            ledger.Push(new OrderAuditEntry(state, riskScore, "HOLD"));
                        }
                        else
                        {
                            state = OrderState.Approved;
                            ledger.Push(new OrderAuditEntry(state, riskScore, "AUTO_OK"));
                        }
                        break;

                    case OrderState.RiskHold:
                        if (req.ManualOverride && riskScore < 70)
                        {
                            state = OrderState.Approved;
                            ledger.Push(new OrderAuditEntry(state, riskScore, "OVERRIDE_OK"));
                        }
                        else
                        {
                            ledger.Push(new OrderAuditEntry(state, riskScore, "HOLD_STAY"));
                            return state;
                        }
                        break;

                    case OrderState.Approved:
                        state = OrderState.Fulfilled;
                        ledger.Push(new OrderAuditEntry(state, req.OrderId, "SHIP"));
                        return state;

                    case OrderState.Fulfilled:
                    case OrderState.Rejected:
                        return state;
                }
            }
            return state;
        }

        public OrderResult Process(OrderRequest req)
        {
            RingLedger<OrderAuditEntry> ledger = new RingLedger<OrderAuditEntry>(8);
            int subtotal = 0;
            int taxableTotal = 0;
            int restrictedCount = 0;
            int maxDepth = 0;

            for (int i = 0; i < req.Items.Count; i++)
            {
                int g;
                int t;
                int r;
                int d;
                req.Items[i].ComputeTreeTotals(0, out g, out t, out r, out d);
                subtotal += g;
                taxableTotal += t;
                restrictedCount += r;
                if (d > maxDepth)
                {
                    maxDepth = d;
                }
            }

            int bestDiscount = 0;
            string winningPolicy = "NONE";
            for (int i = 0; i < _policies.Count; i++)
            {
                int disc = _policies[i].ComputeDiscountCents(req, subtotal, maxDepth);
                if (disc > bestDiscount)
                {
                    bestDiscount = disc;
                    winningPolicy = _policies[i].PolicyName;
                }
            }

            int netSubtotal = subtotal - bestDiscount;
            int taxableAfterDiscount = taxableTotal > bestDiscount ? (taxableTotal - bestDiscount) : 0;
            int taxCents = (taxableAfterDiscount * LookupTaxRateBps(req.RegionCode)) / 10000;
            int finalCents = netSubtotal + taxCents;

            int riskScore = _riskCheck.EvaluateRiskScore(req, finalCents, restrictedCount, maxDepth);
            OrderState finalState = AdvanceLifecycle(req, subtotal, riskScore, restrictedCount, ledger);

            uint digest = 0x811C9DC5u;
            digest = Fnv1a.UpdateInt(digest, req.OrderId);
            digest = Fnv1a.UpdateInt(digest, (int)finalState);
            digest = Fnv1a.UpdateInt(digest, subtotal);
            digest = Fnv1a.UpdateInt(digest, taxCents);
            digest = Fnv1a.UpdateInt(digest, finalCents);
            digest = Fnv1a.UpdateInt(digest, riskScore);
            digest = Fnv1a.UpdateString(digest, winningPolicy);
            digest = ledger.Fold(digest, delegate(uint acc, OrderAuditEntry e)
            {
                uint next = Fnv1a.UpdateInt(acc, (int)e.State);
                next = Fnv1a.UpdateInt(next, e.Code);
                return Fnv1a.UpdateString(next, e.Note);
            });

            OrderResult res = new OrderResult();
            res.OrderId = req.OrderId;
            res.FinalState = finalState;
            res.SubtotalCents = subtotal;
            res.TaxCents = taxCents;
            res.FinalCents = finalCents;
            res.RiskScore = riskScore;
            res.Digest = digest;
            return res;
        }
    }

    public static class Program
    {
        private static BundleItem BuildWorkstationBundle()
        {
            BundleItem root = new BundleItem("WS-PRO", 45000, 1, true, false);
            BundleItem gpuKit = new BundleItem("GPU-KIT", 22000, 1, true, true);
            gpuKit.Children.Add(new BundleItem("THERMAL-PAD", 1500, 2, true, false));
            gpuKit.Children.Add(new BundleItem("RISER-GEN5", 4800, 1, true, false));
            root.Children.Add(gpuKit);
            root.Children.Add(new BundleItem("EXT-WARRANTY", 6000, 1, false, false));
            return root;
        }

        private static void RunOrderScenario(OrderProcessor processor, OrderRequest req)
        {
            OrderResult res = processor.Process(req);
            Console.WriteLine(
                string.Format(
                    CultureInfo.InvariantCulture,
                    "ORDER={0} STATUS={1} SUBTOTAL={2} TAX={3} FINAL={4} RISK={5} DIGEST=0x{6:X8}",
                    res.OrderId,
                    res.FinalState.ToString().ToUpperInvariant(),
                    res.SubtotalCents,
                    res.TaxCents,
                    res.FinalCents,
                    res.RiskScore,
                    res.Digest
                )
            );
        }

        public static int Main(string[] args)
        {
            List<IPricingPolicy> policies = new List<IPricingPolicy>();
            policies.Add(new TieredVolumePolicy());
            policies.Add(new LoyaltyCouponPolicy());
            policies.Add(new RegionalPromoPolicy());

            OrderProcessor processor = new OrderProcessor(policies, new CompositeRiskCheck());

            OrderRequest o1 = new OrderRequest(101, CustomerTier.Gold, "US", "SAVE10", 420, 1, false);
            o1.Items.Add(BuildWorkstationBundle());
            RunOrderScenario(processor, o1);

            OrderRequest o2 = new OrderRequest(102, CustomerTier.Standard, "HIGH_RISK", "", 5, 6, false);
            o2.Items.Add(new BundleItem("CRYPTO-HSM", 65000, 2, true, true));
            RunOrderScenario(processor, o2);

            OrderRequest o3 = new OrderRequest(103, CustomerTier.Silver, "EU", "VIP2500", 120, 3, true);
            o3.Items.Add(BuildWorkstationBundle());
            o3.Items.Add(new BundleItem("KEY-MODULE", 9500, 2, true, true));
            RunOrderScenario(processor, o3);

            OrderRequest o4 = new OrderRequest(104, CustomerTier.Enterprise, "APAC", "ENT15", 800, 2, false);
            o4.Items.Add(BuildWorkstationBundle());
            o4.Items.Add(new BundleItem("RACK-KIT", 18000, 2, true, false));
            RunOrderScenario(processor, o4);

            OrderRequest o5 = new OrderRequest(105, CustomerTier.Standard, "US", "", 30, 4, false);
            o5.Items.Add(new BundleItem("SENSOR-X", 12000, 3, true, true));
            RunOrderScenario(processor, o5);

            OrderRequest o6 = new OrderRequest(106, CustomerTier.Gold, "EU", "SAVE10", 200, 1, false);
            RunOrderScenario(processor, o6);

            return 0;
        }
    }
}
