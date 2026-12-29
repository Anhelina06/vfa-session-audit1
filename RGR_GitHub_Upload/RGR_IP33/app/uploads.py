"""Read small documents in memory. Reject aliases and limit YAML nesting."""

import io
import json
import zipfile
import yaml
from defusedxml import ElementTree

MAX_DOCUMENT = 512 * 1024


class LimitedLoader(yaml.SafeLoader):
    depth = nodes = 0

    def compose_node(self, parent, index):
        self.depth += 1
        self.nodes += 1
        if (
            self.depth > 20
            or self.nodes > 2000
            or self.check_event(yaml.events.AliasEvent)
        ):
            raise ValueError("Document exceeds limits")
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1


def read_yaml(data):
    if len(data) > 65536:
        raise ValueError("File too large")
    loader = LimitedLoader(data.decode("utf-8"))
    try:
        item = loader.get_single_data()
    finally:
        loader.dispose()
    return json.dumps(item, ensure_ascii=False, allow_nan=False)


def read_docx(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if len(z.infolist()) > 128:
            raise ValueError("Too many entries")
        part = z.getinfo("word/document.xml")
        if part.file_size > MAX_DOCUMENT or part.compress_type not in (
            zipfile.ZIP_STORED,
            zipfile.ZIP_DEFLATED,
        ):
            raise ValueError("Unsupported document")
        with z.open(part) as f:
            xml = f.read(MAX_DOCUMENT + 1)
    if len(xml) > MAX_DOCUMENT:
        raise ValueError("File too large")
    root = ElementTree.fromstring(
        xml, forbid_dtd=True, forbid_entities=True, forbid_external=True
    )
    ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    return "\n".join(
        "".join(t.text or "" for t in p.iter(ns + "t")) for p in root.iter(ns + "p")
    )[:65536]
