# Unsafe: pulldom parses only while the event stream is read, and the
# feature is turned on before that, after the parseString call.
import xml.sax
import xml.sax.handler
from xml.dom import pulldom
from flask import request


def handle():
    body = request.args.get("xml")
    parser = xml.sax.make_parser()
    events = pulldom.parseString(body, parser)
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    return [node for _, node in events]
