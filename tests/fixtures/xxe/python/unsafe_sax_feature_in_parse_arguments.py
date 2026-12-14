# Unsafe: a call in the parse call's own arguments turns the feature on,
# and arguments run before the parse.
import xml.dom.minidom
import xml.sax
import xml.sax.handler
from flask import request


def allow_entities(parser, text):
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    return text


def handle():
    body = request.args.get("xml")
    parser = xml.sax.make_parser()
    return xml.dom.minidom.parseString(allow_entities(parser, body), parser)
