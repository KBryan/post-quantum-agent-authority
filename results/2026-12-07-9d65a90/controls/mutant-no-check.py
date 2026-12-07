"""Negative control for G3 option A: revert both checks to the code before the fix (a retired
replica that cannot be reached is matched by the path as given and silently not marked).
usage: mutant-no-check.py <rust/src/keystore.rs>"""
import sys
p = sys.argv[1]; s = open(p).read()
old1 = """            let c = store
                .fs
                .canonicalize(d)
                .map_err(|_| Error::RetireUnreachable { replica: d.clone() })?;"""
new1 = "            let c = store.fs.canonicalize(d).unwrap_or_else(|_| d.clone());"
old2 = """        let retiring: Vec<PathBuf> = retire.iter().map(PathBuf::from).collect();
        for d in &retiring {
            if self.fs.canonicalize(d).is_err() {
                return Err(Error::RetireUnreachable { replica: d.clone() });
            }
        }"""
new2 = """        let retiring: Vec<PathBuf> =
            retire.iter().map(PathBuf::from).filter(|d| self.fs.canonicalize(d).is_ok()).collect();"""
for a, b in ((old1, new1), (old2, new2)):
    assert s.count(a) == 1, a[:60]
    s = s.replace(a, b)
open(p, "w").write(s)
print("mutant written")
