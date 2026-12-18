# Count-before-sign limit search (2000 transactions per row; Python 3.9.6)

| set | cap | strategy | admitted | mean proof limit charged | attempts mean / p99 / max | fee bumps (txs needing one) | search time mean / max |
|---|---|---|---|---|---|---|---|
| H5/W2 | 100,000 | cap | 2000/2000 | 99,229 | 1.0 / 1 / 2 | 3 | 0.07 ms / 0.45 ms |
| H5/W2 | 100,000 | ascend | 2000/2000 | 84,712 | 183.9 / 196 / 205 | 0 | 12.61 ms / 20.24 ms |
| H5/W2 | 100,000 | nocount | 0/2000 | nan | 1.0 / 1 / 1 | 0 | 0.07 ms / 0.40 ms |
| H5/W2 | 300,000 | cap | 2000/2000 | 299,229 | 1.0 / 1 / 1 | 0 | 0.07 ms / 0.26 ms |
| H5/W2 | 300,000 | ascend | 2000/2000 | 84,712 | 183.9 / 196 / 205 | 0 | 12.66 ms / 21.34 ms |
| H5/W2 | 300,000 | nocount | 1998/2000 | 100,747 | 1.0 / 1 / 1 | 0 | 0.15 ms / 25.07 ms |
| H5/W4 | 300,000 | cap | 2000/2000 | 299,229 | 1.0 / 1 / 1 | 0 | 0.06 ms / 0.51 ms |
| H5/W4 | 300,000 | ascend | 2000/2000 | 140,382 | 443.5 / 475 / 487 | 0 | 19.62 ms / 45.38 ms |
| H5/W4 | 300,000 | nocount | 2000/2000 | 194,447 | 1.0 / 1 / 1 | 0 | 0.05 ms / 0.24 ms |
