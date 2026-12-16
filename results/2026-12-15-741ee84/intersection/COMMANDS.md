# Intersection study: raw results at `741ee84`

Python 3.9.6, standard library only. Machine: 15 cores, 24 GiB, macOS 26.6.2.

Commands, from the repository root:

```sh
python3 -I -m unittest discover -s scripts/research -v     # unittest.txt
python3 -I scripts/research/intersection.py <this directory>   # summary.txt, intersection.json, ih1.csv, sweep.csv
```

Wall time: 64 s. Seeds are fixed in `intersection.py`, so a rerun reproduces every number.
