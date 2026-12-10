# Unsafe: the inner parse uses a parser with the feature on; the outer
# parse with a default parser shares its statement.
import xml.dom.minidom
import xml.sax
import xml.sax.handler
from flask import request


def handle():
    body = request.args.get("xml")
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    xml.sax.parseString(xml.dom.minidom.parseString(body, parser).toxml(), xml.sax.ContentHandler())
