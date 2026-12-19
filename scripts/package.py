"""Package prebuilt x64 libraries and their license notices."""
from pathlib import Path
from hashlib import sha256
from zipfile import ZipFile, ZIP_DEFLATED

root = Path(__file__).resolve().parents[1]
dist = root / "dist"
version = "0.1.0"
prefix = "better-cpa-v" + version
files = []
for system, ext in [("windows", "dll"), ("linux", "so")]:
    binary = dist / (prefix + "." + ext)
    package = dist / (prefix + "-" + system + "-amd64.zip")
    with ZipFile(package, "w", compression=ZIP_DEFLATED) as z:
        z.write(binary, f"plugins/{system}/amd64/{binary.name}")
        for f in [root / "README.md", *sorted((root / "licenses").glob("*.txt"))]:
            z.write(f, "better-cpa-docs/" + f.relative_to(root).as_posix())
    with ZipFile(package) as z:
        assert z.testzip() is None
        assert z.read(z.namelist()[0]) == binary.read_bytes()
    files.extend([binary, package])

helper_package = dist / "better-cpa-login-helper-linux-amd64.zip"
with ZipFile(helper_package, "w", compression=ZIP_DEFLATED) as z:
    helper = root / "helper"
    for f in sorted(helper.rglob("*")):
        if f.is_file() and "__pycache__" not in f.parts and f.suffix != ".pyc":
            z.write(f, "better-cpa-login-helper/" + f.relative_to(helper).as_posix())
with ZipFile(helper_package) as z:
    assert z.testzip() is None
    assert any(n.endswith("/login.py") for n in z.namelist())
files.append(helper_package)

source = dist / (prefix + "-source.zip")
with ZipFile(source, "w", compression=ZIP_DEFLATED) as z:
    for folder in ("cmd", "internal", "scripts", "licenses", "helper"):
        for f in sorted((root / folder).rglob("*")):
            if f.is_file() and "__pycache__" not in f.parts:
                z.write(f, "better-cpa/" + f.relative_to(root).as_posix())
    for name in ("go.mod", "README.md"):
        z.write(root / name, "better-cpa/" + name)
with ZipFile(source) as z:
    assert z.testzip() is None
files.append(source)
sums = "".join(sha256(f.read_bytes()).hexdigest() + "  " + f.name + "\n" for f in files)
(dist / "SHA256SUMS.txt").write_text(sums, encoding="ascii")
print(sums)
