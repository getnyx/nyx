# Safe: the feature is set, but to False.
import xml.dom.minidom
import xml.sax
import xml.sax.handler
from flask import request


def handle():
    body = request.args.get("xml")
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, False)
    parser.setFeature(xml.sax.handler.feature_namespaces, True)
    return xml.dom.minidom.parseString(body, parser)
