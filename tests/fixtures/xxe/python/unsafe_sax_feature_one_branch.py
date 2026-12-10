# Unsafe: the feature is enabled on one path that reaches the parse.
import xml.dom.minidom
import xml.sax
from flask import request


def handle():
    body = request.args.get("xml")
    parser = xml.sax.make_parser()
    if request.args.get("dtd"):
        parser.setFeature("http://xml.org/sax/features/external-general-entities", True)
    return xml.dom.minidom.parseString(body, parser)
