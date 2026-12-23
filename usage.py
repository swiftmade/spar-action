"""Where the code imports the packages in its lockfiles, so spar can show who uses a vulnerable package.

Usage: usage.py trivy.json usage.json, from the repository's root. Reads the files git tracks and writes only
package names, file paths and line numbers: no code. It looks at import statements, not at what they do, so
"not imported" can still mean "started by a script or named in a config file".
"""
import collections, json, pathlib, re, subprocess, sys

NODE = {"npm", "pnpm", "yarn", "bun"}
PYTHON = {"pip", "poetry", "uv", "pipenv", "pylock"}
SUFFIXES = {
    **dict.fromkeys((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro"), "node"),
    ".py": "python",
    ".go": "go",
}
PLACES = 20
MAX_BYTES = 1_000_000  # bigger ones are bundles

NODE_IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire(?:\.resolve)?\s*\(\s*)["']([^"'\n]+)["']""")
PY_IMPORT = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import\b|import\s+([\w., \t]+))")
GO_IMPORT = re.compile(r"""^\s*(?:import\s+)?(?:[\w.]+\s+)?"([^"\s]+)"\s*(?://.*)?$""")
# Python packages whose module has another name.
MODULES = {
    "pillow": "PIL", "pyyaml": "yaml", "beautifulsoup4": "bs4", "opencv-python": "cv2", "scikit-learn": "sklearn",
    "python-dateutil": "dateutil", "pyjwt": "jwt", "pymupdf": "fitz", "psycopg2-binary": "psycopg2", "attrs": "attr",
    "python-dotenv": "dotenv", "pycryptodome": "Crypto", "protobuf": "google.protobuf", "mysqlclient": "MySQLdb",
    "djangorestframework": "rest_framework", "python-multipart": "multipart", "gitpython": "git", "pyopenssl": "OpenSSL",
    "python-jose": "jose", "setuptools": "setuptools", "msgpack": "msgpack", "websocket-client": "websocket",
}


def language(kind):
    return "node" if kind in NODE else "python" if kind in PYTHON else "go" if kind == "gomod" else None


def prefixes(name, separator):
    """a/b/c, a/b, a: the package a path belongs to is the longest that is known."""
    parts = name.split(separator)
    return [separator.join(parts[:n]) for n in range(len(parts), 0, -1)]


def modules_in(lang, line):
    if lang == "node":
        return NODE_IMPORT.findall(line)
    if lang == "go":
        return GO_IMPORT.findall(line)
    m = PY_IMPORT.match(line)
    if not m:
        return []
    return [m.group(1)] if m.group(1) else [part.split(" as ")[0].strip() for part in m.group(2).split(",")]


def main(report_path, out_path):
    report = json.load(open(report_path))
    known = {"node": {}, "python": {}, "go": {}}  # imported name -> package name
    kinds = collections.defaultdict(set)
    for result in report.get("Results") or []:
        lang = language(result.get("Type"))
        if not lang or not result.get("Packages"):
            continue
        kinds[lang].add(result["Type"])
        for p in result["Packages"]:
            name = p["Name"]
            module = name
            if lang == "python":
                normal = re.sub(r"[-_.]+", "-", name).lower()
                module = MODULES.get(normal, normal.replace("-", "_")).lower()
            known[lang][module] = name

    found = collections.defaultdict(list)
    tracked = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True).stdout.decode(errors="replace").split("\0")
    for name in tracked:
        path = pathlib.Path(name)
        lang = SUFFIXES.get(path.suffix)
        if not lang or not known[lang] or "node_modules" in path.parts or "vendor" in path.parts or name.endswith(".min.js"):
            continue
        # A link can point outside the repository.
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
            continue
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            for module in modules_in(lang, line) if len(line) < 2000 else []:
                module = module.lower() if lang == "python" else module
                package = next((known[lang][p] for p in prefixes(module, "." if lang == "python" else "/") if p in known[lang]), None)
                if package and (name, number) not in found[(lang, package)]:
                    found[(lang, package)].append((name, number))

    json.dump({
        "schema": 1,
        "types": sorted(k for ks in kinds.values() for k in ks),
        "packages": [
            {"type": kind, "name": package, "total": len(places), "places": [{"file": f, "line": n} for f, n in places[:PLACES]]}
            for (lang, package), places in sorted(found.items())
            for kind in sorted(kinds[lang])
        ],
    }, open(out_path, "w"))


if __name__ == "__main__":
    main(*sys.argv[1:])
