"""Build an offline VSIX using only the Python standard library."""

import json
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent
PACKAGE = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
FILES = [
    "package.json", "README.md", "language-configuration.json",
    "snippets/sust.json", "syntaxes/sust.tmLanguage.json",
    "extension.js", "language.js", "compiler.js", "server.js",
]


def manifest():
    p = PACKAGE
    root = ElementTree.Element("PackageManifest", {
        "Version": "2.0.0",
        "xmlns": "http://schemas.microsoft.com/developer/vsx-schema/2011",
    })
    node = ElementTree.SubElement
    meta = node(root, "Metadata")
    node(meta, "Identity", Id=p["name"], Version=p["version"],
         Publisher=p["publisher"], Language="en-US")
    node(meta, "DisplayName").text = p["displayName"]
    node(meta, "Description").text = p["description"]
    node(meta, "Categories").text = ",".join(p["categories"])
    node(meta, "License").text = "extension/LICENSE.txt"
    props = node(meta, "Properties")
    node(props, "Property", Id="Microsoft.VisualStudio.Code.Engine", Value=p["engines"]["vscode"])
    node(props, "Property", Id="Microsoft.VisualStudio.Code.ExtensionKind", Value="workspace")
    node(node(root, "Installation"), "InstallationTarget", Id="Microsoft.VisualStudio.Code")
    node(root, "Dependencies")
    assets = node(root, "Assets")
    for kind, name in [
        ("Microsoft.VisualStudio.Code.Manifest", "package.json"),
        ("Microsoft.VisualStudio.Services.Content.Details", "README.md"),
        ("Microsoft.VisualStudio.Services.Content.License", "LICENSE.txt"),
    ]:
        node(assets, "Asset", Type=kind, Path="extension/" + name, Addressable="true")
    return ElementTree.tostring(root, encoding="utf-8", xml_declaration=True)


def build():
    entries = {
        "extension.vsixmanifest": manifest(),
        "[Content_Types].xml": b"""<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="vsixmanifest" ContentType="text/xml"/>
  <Default Extension="json" ContentType="application/json"/>
  <Default Extension="js" ContentType="application/javascript"/>
  <Default Extension="md" ContentType="text/markdown"/>
  <Default Extension="txt" ContentType="text/plain"/>
</Types>""",
        "extension/LICENSE.txt": (ROOT.parents[1] / "LICENSE").read_bytes(),
    }
    for name in FILES:
        data = (ROOT / name).read_bytes()
        if name.endswith(".json"):
            json.loads(data)
        entries["extension/" + name] = data
    output = ROOT / "dist" / f"{PACKAGE['name']}-{PACKAGE['version']}.vsix"
    output.parent.mkdir(exist_ok=True)
    with ZipFile(output, "w") as archive:
        for name, data in entries.items():
            archive.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)
    with ZipFile(output) as archive:
        if archive.testzip() is not None or set(archive.namelist()) != set(entries):
            raise ValueError("VSIX verification failed")
    print(output)


if __name__ == "__main__":
    build()
