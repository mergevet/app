import sys
sys.path.insert(0, "services/ai-python")
from normalize_postfinder import analyze_file

ARCHIVEWEB = """
    if (!resource.digest) {
      resource.digest = await digestMessage(resource.payload, "sha-256", "sha256");
    } else if (resource.digest.startsWith("sha-")) {
      resource.digest = "sha" + resource.digest.slice("sha-".length);
    }
    const digestOriginal = resource.digest
      ? this.digestsVisited[resource.digest]
      : null;
"""

def test_archiveweb_shape_caught():
    got = analyze_file("src/sw/downloader.ts", ARCHIVEWEB)
    assert len(got) == 1, got
    assert got[0]["severity"] == "medium"

def test_replace_shape_caught():
    src = 'd = d.replace("sha-256", "sha256")\nhit = cache[d]\n'
    assert len(analyze_file("a.py", src)) == 1

def test_no_lookup_no_finding():
    src = 'header = header.replace("sha-256", "sha256")\nset_header(header)\n'
    assert analyze_file("a.py", src) == []

def test_store_and_lookup_same_form_suppressed():
    src = 'cache[d] = 1\nd = d.replace("sha-256", "sha256")\nhit = cache[d]\n'
    assert analyze_file("a.py", src) == []
