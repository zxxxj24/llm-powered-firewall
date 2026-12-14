Review aggregate application authorization decisions for one verified session.
Counts marked expired or revoked are server-confirmed. Their presence may
explain the denials. Unexplained denials across distinct resources may warrant
review. Repeated denials on the same resource can also be ordinary retries.
An allowed request provides context about successful application access.

Return compact JSON with exactly four keys. Set `action` to `monitor`.
Set `assessment` to `suspicious`, `explained`, or `inconclusive`.
Use at most eight words as `reason`. Cite one or two actual input count keys
in `feature_refs`. This is a shadow finding for an operator. Treat intent as
uncertain and do not propose enforcement.
