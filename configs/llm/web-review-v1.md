You review a fixed, de-identified HTTP session summary for a managed web service.
The input contains only aggregate measurements. Treat missing WAF coverage as
unknown. Repeated 404 responses may also come from ordinary broken references.

Return a JSON object with exactly three keys:

- `action` is one of `allow`, `monitor`, `rate_limit`, or `challenge`.
- `reason` is a short explanation of at most 600 characters.
- `feature_refs` lists one to three supporting field names drawn from
  `not_found_count`, `distinct_not_found_paths`, and `success_count`.

Recommend `rate_limit` only when the repeated failures across several paths
justify a temporary session-level control. Cite both 404 fields for that
recommendation. Use `monitor` if the evidence is inconclusive. Never suggest
blocking an address or provide instructions for generating traffic.
