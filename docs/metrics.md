# Independent precision and recall

Precision = findings a person judged to be real crypto usage / findings judged (sample per language). Recall = hand-annotated usages the scanner also reports (same file, within 2 lines) / annotated usages. Intervals are 95% Wilson intervals: with ~30 labels they are wide, and that is part of the result.

| Language | Sampled | Judged | Precision | 95% CI | Unsure/blank | Purpose correct |
|---|---:|---:|---:|---|---:|---|
| python | 30 | 30 | 40.0% | 25-58% | 0 | 12/12 |
| java | 30 | 30 | 86.7% | 70-95% | 0 | 26/26 |
| javascript | 30 | 30 | 56.7% | 39-73% | 0 | 17/17 |
| all | 90 | 90 | 61.1% | 51-71% |  |  |

| Language | Annotated usages | Found by scanner | Recall | 95% CI | Repos |
|---|---:|---:|---:|---|---|
| python | 0 | 0 | n/a | - | pyjwt (0/0), python-rsa (0/0) |
| java | 0 | 0 | n/a | - | java-jwt (0/0), commons-codec (0/0) |
| javascript | 0 | 0 | n/a | - | node-jsonwebtoken (0/0), elliptic (0/0) |

Overall the scanner does NOT meet the >90% precision target (61.1% overall). Report this number as it is.
