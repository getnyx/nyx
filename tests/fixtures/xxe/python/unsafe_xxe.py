# Unsafe: the SAX parser is told to include external general entities
# (off by default since Python 3.7.1) and then parses tainted XML.
import xml.dom.minidom
import xml.sax
import xml.sax.handler
from flask import request


def handle():
    body = request.args.get("xml")
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    return xml.dom.minidom.parseString(body, parser)
