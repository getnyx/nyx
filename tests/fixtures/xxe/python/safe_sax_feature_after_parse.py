# Safe: the feature is enabled only after the tainted XML was parsed.
import xml.dom.minidom
import xml.sax
import xml.sax.handler
from flask import request


def handle():
    body = request.args.get("xml")
    parser = xml.sax.make_parser()
    doc = xml.dom.minidom.parseString(body, parser)
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    return doc
