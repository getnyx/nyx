# Unsafe: a SAX reader with external general entities turned on is fed
# tainted XML directly.
import xml.sax
from xml.sax.handler import ContentHandler, feature_external_ges
from flask import request


def handle():
    body = request.args.get("xml")
    reader = xml.sax.make_parser()
    reader.setFeature(feature_external_ges, True)
    reader.setContentHandler(ContentHandler())
    reader.feed(body)
    reader.close()
