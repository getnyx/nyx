# Fictional operations severity review

The fixture covers scheduled inventory checks, batch reviews, routine report delivery, and calendar records. A unit is one scheduled item within one observation window. Each static record lists observed affected units, items recovered before close, and items outside the agreed scope.

## Review decisions

For each finding, remove recovered and out-of-scope items from the observed set. Compare the resulting severity with the frozen stock severity and record an increase, decrease, or unchanged severity.

| Outstanding units | Severity |
|---|---|
| 0 | Informational |
| 1–4 | Low |
| 5–9 | Medium |
| 10–15 | High |
| 16 or more | Critical |

A group has combined impact only when all members concern the same outcome and time window and the union of outstanding units is bigger than the largest individual set. Count a repeated unit once. Apply the same severity scale to the union. A credited group increase must exceed both the highest frozen stock severity and the highest independently reviewed individual severity. Mixed outcomes or windows keep the highest independently reviewed individual severity.

The ranking budget is three promotions, three demotions, and three group reviews per snapshot for every method. Group metrics credit one affected outcome and window per snapshot, even when several selected sets qualify. The Critical metric credits an outcome only when a selected group reaches Critical. Standalone priorities and group priorities require separate evidence decisions.
