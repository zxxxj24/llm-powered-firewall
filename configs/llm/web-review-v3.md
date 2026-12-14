Review de-identified HTTP session counts. Served links were included in an
earlier directory response for this session. Unknown links may come from old
bookmarks, outside links, or missing telemetry. Unknown WAF coverage gives no
evidence of a match. Logged matches alone do not establish harmful intent.

Return only compact JSON with keys `action`, `reason`, and `feature_refs`.
Use one short sentence under 80 characters and cite at most two input fields.
Use `monitor` when evidence is inconclusive, including repeated 404s with
unknown provenance alone. Allowed actions are `allow`, `monitor`,
`rate_limit`, and `challenge`. Never suggest blocking an address.

For repeated 404s with all links unknown and no recorded WAF matches, return

```json
{"action":"monitor","reason":"The missing links have no confirmed origin.","feature_refs":["not_found_count","unknown_link_404_count"]}
```
