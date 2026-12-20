# Trivy and Grype comparison — December 2026 Python container images

## Principal results

The verified catalog selected **36 linux/amd64 images**. The totals below count image–CVE pairs: a CVE present in multiple images counts once in each image.

| Trivy | Grype | Shared | Trivy only | Grype only | Union |
| --- | --- | --- | --- | --- | --- |
| 70,821 | 10,918 | 8,891 | 61,930 | 2,027 | 72,848 |

- Shared CVEs represented **12.20%** of the union. The two scanners agreed on severity for **4,027 of 8,891 shared pairs (45.29%)**; **4,864** differed.
- Trivy reported more distinct CVEs on **18** images; Grype on **18**; **0** tied.
- Within-scanner severity conflicts affected **0** Trivy pairs and **24** Grype pairs. The raw-label counts and conflict flags are in `cve_details.csv`.
- Excluded non-CVE primary findings: **1,418** Trivy rows and **324** Grype rows, before deduplication.

### Severity across all images

| Severity | Trivy | Grype | Shared: Trivy | Shared: Grype | Shared: same | Trivy only | Grype only |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Critical | 217 | 402 | 156 | 336 | 156 | 61 | 66 |
| High | 8,221 | 2,333 | 1,455 | 1,847 | 1,227 | 6,766 | 486 |
| Medium | 47,870 | 3,884 | 3,111 | 2,709 | 2,331 | 44,759 | 1,175 |
| Low | 14,279 | 703 | 4,115 | 463 | 313 | 10,164 | 240 |
| Negligible | 0 | 3,550 | 0 | 3,490 | 0 | 0 | 60 |
| Unknown | 234 | 46 | 54 | 46 | 0 | 180 | 0 |
| Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### Most frequent severity disagreements

| Trivy severity | Grype severity | Shared image–CVE pairs |
| --- | --- | --- |
| Low | Negligible | 3,460 |
| Medium | High | 476 |
| High | Medium | 180 |
| Low | Medium | 150 |
| Medium | Low | 144 |

## Comparison by OS variant

Counts are sums over the six images in each variant. Percentages use pooled counts (shared ÷ union and severity agreement ÷ shared). The variant CSV includes mean, minimum and maximum per image.

| OS variant | Images | Trivy | Grype | Shared | Trivy only | Grype only | Union | Shared / union % | Agreement % |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| alpine3.21 | 6 | 57 | 458 | 6 | 51 | 452 | 509 | 1.18 | 100.00 |
| alpine3.22 | 6 | 87 | 392 | 36 | 51 | 356 | 443 | 8.13 | 50.00 |
| bookworm | 6 | 10532 | 3957 | 3721 | 6811 | 236 | 10768 | 34.56 | 45.34 |
| bullseye | 6 | 57555 | 3745 | 3480 | 54075 | 265 | 57820 | 6.02 | 45.00 |
| slim-bookworm | 6 | 1027 | 1296 | 946 | 81 | 350 | 1377 | 68.70 | 47.57 |
| slim-bullseye | 6 | 1563 | 1070 | 702 | 861 | 368 | 1931 | 36.35 | 42.74 |

## Totals for all 36 images

| Image | Built Python | Trivy | Grype | Shared | Trivy only | Grype only | Union | Trivy conflicts | Grype conflicts |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3.9/alpine3.21 | 3.9.23 | 13 | 78 | 1 | 12 | 77 | 90 | 0 | 0 |
| 3.10/alpine3.21 | 3.10.18 | 12 | 77 | 1 | 11 | 76 | 88 | 0 | 0 |
| 3.11/alpine3.21 | 3.11.13 | 11 | 76 | 1 | 10 | 75 | 86 | 0 | 0 |
| 3.12/alpine3.21 | 3.12.11 | 7 | 76 | 1 | 6 | 75 | 82 | 0 | 0 |
| 3.13/alpine3.21 | 3.13.5 | 7 | 76 | 1 | 6 | 75 | 82 | 0 | 0 |
| 3.14-rc/alpine3.21 | 3.14.0b4 | 7 | 75 | 1 | 6 | 74 | 81 | 0 | 0 |
| 3.9/alpine3.22 | 3.9.23 | 18 | 67 | 6 | 12 | 61 | 79 | 0 | 0 |
| 3.10/alpine3.22 | 3.10.18 | 17 | 66 | 6 | 11 | 60 | 77 | 0 | 0 |
| 3.11/alpine3.22 | 3.11.13 | 16 | 65 | 6 | 10 | 59 | 75 | 0 | 0 |
| 3.12/alpine3.22 | 3.12.11 | 12 | 65 | 6 | 6 | 59 | 71 | 0 | 0 |
| 3.13/alpine3.22 | 3.13.5 | 12 | 65 | 6 | 6 | 59 | 71 | 0 | 0 |
| 3.14-rc/alpine3.22 | 3.14.0b4 | 12 | 64 | 6 | 6 | 58 | 70 | 0 | 0 |
| 3.9/bookworm | 3.9.23 | 3283 | 667 | 626 | 2657 | 41 | 3324 | 0 | 2 |
| 3.10/bookworm | 3.10.18 | 1453 | 659 | 619 | 834 | 40 | 1493 | 0 | 2 |
| 3.11/bookworm | 3.11.13 | 1452 | 658 | 619 | 833 | 39 | 1491 | 0 | 2 |
| 3.12/bookworm | 3.12.11 | 1448 | 658 | 619 | 829 | 39 | 1487 | 0 | 2 |
| 3.13/bookworm | 3.13.5 | 1448 | 658 | 619 | 829 | 39 | 1487 | 0 | 2 |
| 3.14-rc/bookworm | 3.14.0b4 | 1448 | 657 | 619 | 829 | 38 | 1486 | 0 | 2 |
| 3.9/bullseye | 3.9.23 | 9596 | 625 | 580 | 9016 | 45 | 9641 | 0 | 2 |
| 3.10/bullseye | 3.10.18 | 9595 | 625 | 580 | 9015 | 45 | 9640 | 0 | 2 |
| 3.11/bullseye | 3.11.13 | 9594 | 624 | 580 | 9014 | 44 | 9638 | 0 | 2 |
| 3.12/bullseye | 3.12.11 | 9590 | 624 | 580 | 9010 | 44 | 9634 | 0 | 2 |
| 3.13/bullseye | 3.13.5 | 9590 | 624 | 580 | 9010 | 44 | 9634 | 0 | 2 |
| 3.14-rc/bullseye | 3.14.0b4 | 9590 | 623 | 580 | 9010 | 43 | 9633 | 0 | 2 |
| 3.9/slim-bookworm | 3.9.23 | 186 | 229 | 169 | 17 | 60 | 246 | 0 | 0 |
| 3.10/slim-bookworm | 3.10.18 | 185 | 228 | 169 | 16 | 59 | 244 | 0 | 0 |
| 3.11/slim-bookworm | 3.11.13 | 184 | 227 | 169 | 15 | 58 | 242 | 0 | 0 |
| 3.12/slim-bookworm | 3.12.11 | 180 | 227 | 169 | 11 | 58 | 238 | 0 | 0 |
| 3.13/slim-bookworm | 3.13.5 | 146 | 193 | 135 | 11 | 58 | 204 | 0 | 0 |
| 3.14-rc/slim-bookworm | 3.14.0b4 | 146 | 192 | 135 | 11 | 57 | 203 | 0 | 0 |
| 3.9/slim-bullseye | 3.9.23 | 264 | 180 | 117 | 147 | 63 | 327 | 0 | 0 |
| 3.10/slim-bullseye | 3.10.18 | 263 | 179 | 117 | 146 | 62 | 325 | 0 | 0 |
| 3.11/slim-bullseye | 3.11.13 | 262 | 178 | 117 | 145 | 61 | 323 | 0 | 0 |
| 3.12/slim-bullseye | 3.12.11 | 258 | 178 | 117 | 141 | 61 | 319 | 0 | 0 |
| 3.13/slim-bullseye | 3.13.5 | 258 | 178 | 117 | 141 | 61 | 319 | 0 | 0 |
| 3.14-rc/slim-bullseye | 3.14.0b4 | 258 | 177 | 117 | 141 | 60 | 318 | 0 | 0 |

## Severity comparison for all 36 images

`Shared: Trivy` and `Shared: Grype` are the respective scanner marginals among shared CVEs. `Shared: same` is their cross-tabulation diagonal. A CVE with different severities contributes to the respective marginals but not the diagonal or either exclusive column.

### alpine3.21

[Grouped severity chart](charts/severity-alpine3.21.svg)

| Python label | Severity | Trivy | Grype | Shared: Trivy | Shared: Grype | Shared: same | Trivy only | Grype only |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3.9 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.9 | High | 5 | 21 | 1 | 1 | 1 | 4 | 20 |
| 3.9 | Medium | 7 | 44 | 0 | 0 | 0 | 7 | 44 |
| 3.9 | Low | 1 | 9 | 0 | 0 | 0 | 1 | 9 |
| 3.9 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.9 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.9 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.10 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.10 | High | 4 | 21 | 1 | 1 | 1 | 3 | 20 |
| 3.10 | Medium | 7 | 43 | 0 | 0 | 0 | 7 | 43 |
| 3.10 | Low | 1 | 9 | 0 | 0 | 0 | 1 | 9 |
| 3.10 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.10 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.10 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.11 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.11 | High | 4 | 20 | 1 | 1 | 1 | 3 | 19 |
| 3.11 | Medium | 6 | 43 | 0 | 0 | 0 | 6 | 43 |
| 3.11 | Low | 1 | 9 | 0 | 0 | 0 | 1 | 9 |
| 3.11 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.11 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.11 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.12 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.12 | High | 1 | 20 | 1 | 1 | 1 | 0 | 19 |
| 3.12 | Medium | 5 | 43 | 0 | 0 | 0 | 5 | 43 |
| 3.12 | Low | 1 | 9 | 0 | 0 | 0 | 1 | 9 |
| 3.12 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.12 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.12 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.13 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.13 | High | 1 | 20 | 1 | 1 | 1 | 0 | 19 |
| 3.13 | Medium | 5 | 43 | 0 | 0 | 0 | 5 | 43 |
| 3.13 | Low | 1 | 9 | 0 | 0 | 0 | 1 | 9 |
| 3.13 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.13 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.13 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.14-rc | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.14-rc | High | 1 | 19 | 1 | 1 | 1 | 0 | 18 |
| 3.14-rc | Medium | 5 | 43 | 0 | 0 | 0 | 5 | 43 |
| 3.14-rc | Low | 1 | 9 | 0 | 0 | 0 | 1 | 9 |
| 3.14-rc | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.14-rc | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.14-rc | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### alpine3.22

[Grouped severity chart](charts/severity-alpine3.22.svg)

| Python label | Severity | Trivy | Grype | Shared: Trivy | Shared: Grype | Shared: same | Trivy only | Grype only |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3.9 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.9 | High | 7 | 20 | 3 | 5 | 3 | 4 | 15 |
| 3.9 | Medium | 9 | 36 | 2 | 1 | 0 | 7 | 35 |
| 3.9 | Low | 2 | 7 | 1 | 0 | 0 | 1 | 7 |
| 3.9 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.9 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.9 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.10 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.10 | High | 6 | 20 | 3 | 5 | 3 | 3 | 15 |
| 3.10 | Medium | 9 | 35 | 2 | 1 | 0 | 7 | 34 |
| 3.10 | Low | 2 | 7 | 1 | 0 | 0 | 1 | 7 |
| 3.10 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.10 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.10 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.11 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.11 | High | 6 | 19 | 3 | 5 | 3 | 3 | 14 |
| 3.11 | Medium | 8 | 35 | 2 | 1 | 0 | 6 | 34 |
| 3.11 | Low | 2 | 7 | 1 | 0 | 0 | 1 | 7 |
| 3.11 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.11 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.11 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.12 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.12 | High | 3 | 19 | 3 | 5 | 3 | 0 | 14 |
| 3.12 | Medium | 7 | 35 | 2 | 1 | 0 | 5 | 34 |
| 3.12 | Low | 2 | 7 | 1 | 0 | 0 | 1 | 7 |
| 3.12 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.12 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.12 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.13 | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.13 | High | 3 | 19 | 3 | 5 | 3 | 0 | 14 |
| 3.13 | Medium | 7 | 35 | 2 | 1 | 0 | 5 | 34 |
| 3.13 | Low | 2 | 7 | 1 | 0 | 0 | 1 | 7 |
| 3.13 | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.13 | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.13 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.14-rc | Critical | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.14-rc | High | 3 | 18 | 3 | 5 | 3 | 0 | 13 |
| 3.14-rc | Medium | 7 | 35 | 2 | 1 | 0 | 5 | 34 |
| 3.14-rc | Low | 2 | 7 | 1 | 0 | 0 | 1 | 7 |
| 3.14-rc | Negligible | 0 | 2 | 0 | 0 | 0 | 0 | 2 |
| 3.14-rc | Unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.14-rc | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### bookworm

[Grouped severity chart](charts/severity-bookworm.svg)

| Python label | Severity | Trivy | Grype | Shared: Trivy | Shared: Grype | Shared: same | Trivy only | Grype only |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3.9 | Critical | 11 | 22 | 9 | 21 | 9 | 2 | 1 |
| 3.9 | High | 419 | 141 | 102 | 129 | 87 | 317 | 12 |
| 3.9 | Medium | 2129 | 224 | 220 | 200 | 168 | 1909 | 24 |
| 3.9 | Low | 712 | 40 | 287 | 36 | 23 | 425 | 4 |
| 3.9 | Negligible | 0 | 234 | 0 | 234 | 0 | 0 | 0 |
| 3.9 | Unknown | 12 | 6 | 8 | 6 | 0 | 4 | 0 |
| 3.9 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.10 | Critical | 10 | 22 | 9 | 21 | 9 | 1 | 1 |
| 3.10 | High | 189 | 138 | 99 | 126 | 84 | 90 | 12 |
| 3.10 | Medium | 795 | 220 | 217 | 197 | 165 | 578 | 23 |
| 3.10 | Low | 447 | 39 | 286 | 35 | 22 | 161 | 4 |
| 3.10 | Negligible | 0 | 234 | 0 | 234 | 0 | 0 | 0 |
| 3.10 | Unknown | 12 | 6 | 8 | 6 | 0 | 4 | 0 |
| 3.10 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.11 | Critical | 10 | 22 | 9 | 21 | 9 | 1 | 1 |
| 3.11 | High | 189 | 137 | 99 | 126 | 84 | 90 | 11 |
| 3.11 | Medium | 794 | 220 | 217 | 197 | 165 | 577 | 23 |
| 3.11 | Low | 447 | 39 | 286 | 35 | 22 | 161 | 4 |
| 3.11 | Negligible | 0 | 234 | 0 | 234 | 0 | 0 | 0 |
| 3.11 | Unknown | 12 | 6 | 8 | 6 | 0 | 4 | 0 |
| 3.11 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.12 | Critical | 10 | 22 | 9 | 21 | 9 | 1 | 1 |
| 3.12 | High | 186 | 137 | 99 | 126 | 84 | 87 | 11 |
| 3.12 | Medium | 793 | 220 | 217 | 197 | 165 | 576 | 23 |
| 3.12 | Low | 447 | 39 | 286 | 35 | 22 | 161 | 4 |
| 3.12 | Negligible | 0 | 234 | 0 | 234 | 0 | 0 | 0 |
| 3.12 | Unknown | 12 | 6 | 8 | 6 | 0 | 4 | 0 |
| 3.12 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.13 | Critical | 10 | 22 | 9 | 21 | 9 | 1 | 1 |
| 3.13 | High | 186 | 137 | 99 | 126 | 84 | 87 | 11 |
| 3.13 | Medium | 793 | 220 | 217 | 197 | 165 | 576 | 23 |
| 3.13 | Low | 447 | 39 | 286 | 35 | 22 | 161 | 4 |
| 3.13 | Negligible | 0 | 234 | 0 | 234 | 0 | 0 | 0 |
| 3.13 | Unknown | 12 | 6 | 8 | 6 | 0 | 4 | 0 |
| 3.13 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.14-rc | Critical | 10 | 22 | 9 | 21 | 9 | 1 | 1 |
| 3.14-rc | High | 186 | 136 | 99 | 126 | 84 | 87 | 10 |
| 3.14-rc | Medium | 793 | 220 | 217 | 197 | 165 | 576 | 23 |
| 3.14-rc | Low | 447 | 39 | 286 | 35 | 22 | 161 | 4 |
| 3.14-rc | Negligible | 0 | 234 | 0 | 234 | 0 | 0 | 0 |
| 3.14-rc | Unknown | 12 | 6 | 8 | 6 | 0 | 4 | 0 |
| 3.14-rc | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### bullseye

[Grouped severity chart](charts/severity-bullseye.svg)

| Python label | Severity | Trivy | Grype | Shared: Trivy | Shared: Grype | Shared: same | Trivy only | Grype only |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3.9 | Critical | 19 | 25 | 12 | 23 | 12 | 7 | 2 |
| 3.9 | High | 1063 | 132 | 102 | 121 | 91 | 961 | 11 |
| 3.9 | Medium | 6745 | 176 | 176 | 151 | 138 | 6569 | 25 |
| 3.9 | Low | 1752 | 30 | 290 | 25 | 20 | 1462 | 5 |
| 3.9 | Negligible | 0 | 261 | 0 | 259 | 0 | 0 | 2 |
| 3.9 | Unknown | 17 | 1 | 0 | 1 | 0 | 17 | 0 |
| 3.9 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.10 | Critical | 19 | 25 | 12 | 23 | 12 | 7 | 2 |
| 3.10 | High | 1062 | 132 | 102 | 121 | 91 | 960 | 11 |
| 3.10 | Medium | 6745 | 176 | 176 | 151 | 138 | 6569 | 25 |
| 3.10 | Low | 1752 | 30 | 290 | 25 | 20 | 1462 | 5 |
| 3.10 | Negligible | 0 | 261 | 0 | 259 | 0 | 0 | 2 |
| 3.10 | Unknown | 17 | 1 | 0 | 1 | 0 | 17 | 0 |
| 3.10 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.11 | Critical | 19 | 25 | 12 | 23 | 12 | 7 | 2 |
| 3.11 | High | 1062 | 131 | 102 | 121 | 91 | 960 | 10 |
| 3.11 | Medium | 6744 | 176 | 176 | 151 | 138 | 6568 | 25 |
| 3.11 | Low | 1752 | 30 | 290 | 25 | 20 | 1462 | 5 |
| 3.11 | Negligible | 0 | 261 | 0 | 259 | 0 | 0 | 2 |
| 3.11 | Unknown | 17 | 1 | 0 | 1 | 0 | 17 | 0 |
| 3.11 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.12 | Critical | 19 | 25 | 12 | 23 | 12 | 7 | 2 |
| 3.12 | High | 1059 | 131 | 102 | 121 | 91 | 957 | 10 |
| 3.12 | Medium | 6743 | 176 | 176 | 151 | 138 | 6567 | 25 |
| 3.12 | Low | 1752 | 30 | 290 | 25 | 20 | 1462 | 5 |
| 3.12 | Negligible | 0 | 261 | 0 | 259 | 0 | 0 | 2 |
| 3.12 | Unknown | 17 | 1 | 0 | 1 | 0 | 17 | 0 |
| 3.12 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.13 | Critical | 19 | 25 | 12 | 23 | 12 | 7 | 2 |
| 3.13 | High | 1059 | 131 | 102 | 121 | 91 | 957 | 10 |
| 3.13 | Medium | 6743 | 176 | 176 | 151 | 138 | 6567 | 25 |
| 3.13 | Low | 1752 | 30 | 290 | 25 | 20 | 1462 | 5 |
| 3.13 | Negligible | 0 | 261 | 0 | 259 | 0 | 0 | 2 |
| 3.13 | Unknown | 17 | 1 | 0 | 1 | 0 | 17 | 0 |
| 3.13 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.14-rc | Critical | 19 | 25 | 12 | 23 | 12 | 7 | 2 |
| 3.14-rc | High | 1059 | 130 | 102 | 121 | 91 | 957 | 9 |
| 3.14-rc | Medium | 6743 | 176 | 176 | 151 | 138 | 6567 | 25 |
| 3.14-rc | Low | 1752 | 30 | 290 | 25 | 20 | 1462 | 5 |
| 3.14-rc | Negligible | 0 | 261 | 0 | 259 | 0 | 0 | 2 |
| 3.14-rc | Unknown | 17 | 1 | 0 | 1 | 0 | 17 | 0 |
| 3.14-rc | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### slim-bookworm

[Grouped severity chart](charts/severity-slim-bookworm.svg)

| Python label | Severity | Trivy | Grype | Shared: Trivy | Shared: Grype | Shared: same | Trivy only | Grype only |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3.9 | Critical | 2 | 6 | 1 | 4 | 1 | 1 | 2 |
| 3.9 | High | 30 | 48 | 26 | 34 | 14 | 4 | 14 |
| 3.9 | Medium | 91 | 108 | 84 | 73 | 57 | 7 | 35 |
| 3.9 | Low | 58 | 20 | 57 | 13 | 8 | 1 | 7 |
| 3.9 | Negligible | 0 | 46 | 0 | 44 | 0 | 0 | 2 |
| 3.9 | Unknown | 5 | 1 | 1 | 1 | 0 | 4 | 0 |
| 3.9 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.10 | Critical | 2 | 6 | 1 | 4 | 1 | 1 | 2 |
| 3.10 | High | 29 | 48 | 26 | 34 | 14 | 3 | 14 |
| 3.10 | Medium | 91 | 107 | 84 | 73 | 57 | 7 | 34 |
| 3.10 | Low | 58 | 20 | 57 | 13 | 8 | 1 | 7 |
| 3.10 | Negligible | 0 | 46 | 0 | 44 | 0 | 0 | 2 |
| 3.10 | Unknown | 5 | 1 | 1 | 1 | 0 | 4 | 0 |
| 3.10 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.11 | Critical | 2 | 6 | 1 | 4 | 1 | 1 | 2 |
| 3.11 | High | 29 | 47 | 26 | 34 | 14 | 3 | 13 |
| 3.11 | Medium | 90 | 107 | 84 | 73 | 57 | 6 | 34 |
| 3.11 | Low | 58 | 20 | 57 | 13 | 8 | 1 | 7 |
| 3.11 | Negligible | 0 | 46 | 0 | 44 | 0 | 0 | 2 |
| 3.11 | Unknown | 5 | 1 | 1 | 1 | 0 | 4 | 0 |
| 3.11 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.12 | Critical | 2 | 6 | 1 | 4 | 1 | 1 | 2 |
| 3.12 | High | 26 | 47 | 26 | 34 | 14 | 0 | 13 |
| 3.12 | Medium | 89 | 107 | 84 | 73 | 57 | 5 | 34 |
| 3.12 | Low | 58 | 20 | 57 | 13 | 8 | 1 | 7 |
| 3.12 | Negligible | 0 | 46 | 0 | 44 | 0 | 0 | 2 |
| 3.12 | Unknown | 5 | 1 | 1 | 1 | 0 | 4 | 0 |
| 3.12 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.13 | Critical | 2 | 6 | 1 | 4 | 1 | 1 | 2 |
| 3.13 | High | 11 | 36 | 11 | 23 | 8 | 0 | 13 |
| 3.13 | Medium | 74 | 89 | 69 | 55 | 48 | 5 | 34 |
| 3.13 | Low | 54 | 20 | 53 | 13 | 8 | 1 | 7 |
| 3.13 | Negligible | 0 | 42 | 0 | 40 | 0 | 0 | 2 |
| 3.13 | Unknown | 5 | 0 | 1 | 0 | 0 | 4 | 0 |
| 3.13 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.14-rc | Critical | 2 | 6 | 1 | 4 | 1 | 1 | 2 |
| 3.14-rc | High | 11 | 35 | 11 | 23 | 8 | 0 | 12 |
| 3.14-rc | Medium | 74 | 89 | 69 | 55 | 48 | 5 | 34 |
| 3.14-rc | Low | 54 | 20 | 53 | 13 | 8 | 1 | 7 |
| 3.14-rc | Negligible | 0 | 42 | 0 | 40 | 0 | 0 | 2 |
| 3.14-rc | Unknown | 5 | 0 | 1 | 0 | 0 | 4 | 0 |
| 3.14-rc | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### slim-bullseye

[Grouped severity chart](charts/severity-slim-bullseye.svg)

| Python label | Severity | Trivy | Grype | Shared: Trivy | Shared: Grype | Shared: same | Trivy only | Grype only |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3.9 | Critical | 5 | 10 | 4 | 8 | 4 | 1 | 2 |
| 3.9 | High | 56 | 38 | 16 | 24 | 13 | 40 | 14 |
| 3.9 | Medium | 121 | 72 | 44 | 35 | 31 | 77 | 37 |
| 3.9 | Low | 77 | 12 | 53 | 4 | 2 | 24 | 8 |
| 3.9 | Negligible | 0 | 48 | 0 | 46 | 0 | 0 | 2 |
| 3.9 | Unknown | 5 | 0 | 0 | 0 | 0 | 5 | 0 |
| 3.9 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.10 | Critical | 5 | 10 | 4 | 8 | 4 | 1 | 2 |
| 3.10 | High | 55 | 38 | 16 | 24 | 13 | 39 | 14 |
| 3.10 | Medium | 121 | 71 | 44 | 35 | 31 | 77 | 36 |
| 3.10 | Low | 77 | 12 | 53 | 4 | 2 | 24 | 8 |
| 3.10 | Negligible | 0 | 48 | 0 | 46 | 0 | 0 | 2 |
| 3.10 | Unknown | 5 | 0 | 0 | 0 | 0 | 5 | 0 |
| 3.10 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.11 | Critical | 5 | 10 | 4 | 8 | 4 | 1 | 2 |
| 3.11 | High | 55 | 37 | 16 | 24 | 13 | 39 | 13 |
| 3.11 | Medium | 120 | 71 | 44 | 35 | 31 | 76 | 36 |
| 3.11 | Low | 77 | 12 | 53 | 4 | 2 | 24 | 8 |
| 3.11 | Negligible | 0 | 48 | 0 | 46 | 0 | 0 | 2 |
| 3.11 | Unknown | 5 | 0 | 0 | 0 | 0 | 5 | 0 |
| 3.11 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.12 | Critical | 5 | 10 | 4 | 8 | 4 | 1 | 2 |
| 3.12 | High | 52 | 37 | 16 | 24 | 13 | 36 | 13 |
| 3.12 | Medium | 119 | 71 | 44 | 35 | 31 | 75 | 36 |
| 3.12 | Low | 77 | 12 | 53 | 4 | 2 | 24 | 8 |
| 3.12 | Negligible | 0 | 48 | 0 | 46 | 0 | 0 | 2 |
| 3.12 | Unknown | 5 | 0 | 0 | 0 | 0 | 5 | 0 |
| 3.12 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.13 | Critical | 5 | 10 | 4 | 8 | 4 | 1 | 2 |
| 3.13 | High | 52 | 37 | 16 | 24 | 13 | 36 | 13 |
| 3.13 | Medium | 119 | 71 | 44 | 35 | 31 | 75 | 36 |
| 3.13 | Low | 77 | 12 | 53 | 4 | 2 | 24 | 8 |
| 3.13 | Negligible | 0 | 48 | 0 | 46 | 0 | 0 | 2 |
| 3.13 | Unknown | 5 | 0 | 0 | 0 | 0 | 5 | 0 |
| 3.13 | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3.14-rc | Critical | 5 | 10 | 4 | 8 | 4 | 1 | 2 |
| 3.14-rc | High | 52 | 36 | 16 | 24 | 13 | 36 | 12 |
| 3.14-rc | Medium | 119 | 71 | 44 | 35 | 31 | 75 | 36 |
| 3.14-rc | Low | 77 | 12 | 53 | 4 | 2 | 24 | 8 |
| 3.14-rc | Negligible | 0 | 48 | 0 | 46 | 0 | 0 | 2 |
| 3.14-rc | Unknown | 5 | 0 | 0 | 0 | 0 | 5 | 0 |
| 3.14-rc | Missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Shared and exclusive count charts

[All 36 images](charts/shared-and-exclusive-all-images.svg) · [Alpine images](charts/shared-and-exclusive-alpine.svg) · [Debian images](charts/shared-and-exclusive-debian.svg)

## Counting rules and interpretation

- Primary IDs only: Trivy `Results[].Vulnerabilities[].VulnerabilityID` and Grype `matches[].vulnerability.id`. Only exact `CVE-YYYY-NNNN…` identifiers are retained. Related IDs, aliases and non-CVE advisories are excluded.
- Membership is determined by exact CVE ID within each image. Severity comes from Trivy `Severity` and Grype `vulnerability.severity`, with no CVSS recalculation. These exploratory results do not establish either scanner as ground truth.
- Standard severity spelling is normalized for display and comparison, leaving native values and occurrence counts intact as JSON in the detail CSV. The highest reported severity is selected in this order: Critical > High > Medium > Low > Negligible. Additional native labels are preserved; an unranked value is selected only when there is no ranked severity and it is the only unranked label. `Unknown` and `Missing` are separate fallbacks (`null`, absent or blank is missing); a scanner with no finding has a blank selected severity and presence 0. The missing-field counter distinguishes absent keys from explicit `null`. A conflict means more than one distinct severity category in one scanner and image for a CVE.
- The `3.14-rc` historical image label denotes the built version `3.14.0b4` in all six images.
- The complete cross-tabulation includes zero-count cells. Rows and columns correspond to Trivy and Grype, respectively. The comparison is specific to the archived reports and database snapshots.
- Input selection uses only the verified catalog’s authoritative configurations. The catalog and per-image provenance, scanner command evidence and versions, database identities and freshness policy, and validation outcomes are recorded in `validation.json`. Image archives and database binaries are referenced by catalog identity; their checksums were verified in the collection audit, rather than recomputed here.

## Validation and reproduction

**PASS** — 36 unique images; 72 scanner report sizes and SHA-256 values verified; 72,848 unique image–CVE rows; 252 image–severity rows; 1,764 cross-tabulation cells; 6 variant rows. Set partitions, severity and agreement margins, raw classifications, variant sums and CSV round-trips passed.

Use Python 3.11 or later with the standard library. Set `SCRIPT` to the comparison script, `CATALOG` to the canonical catalog, `REPO` to the Git checkout, and `OUTPUT` to a new directory outside both inputs.

```sh
python3 -B "$SCRIPT" --catalog "$CATALOG" --repository "$REPO" --output "$OUTPUT"
```

Verify the completed outputs from their directory with `sha256sum -c SHA256SUMS`.
