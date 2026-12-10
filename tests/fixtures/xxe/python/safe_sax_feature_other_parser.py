# Safe: the feature is enabled on a different parser object than the one
# that parses the tainted XML.
import xml.dom.minidom
import xml.sax
import xml.sax.handler
from flask import request


def handle():
    body = request.args.get("xml")
    strict = xml.sax.make_parser()
    loose = xml.sax.make_parser()
    loose.setFeature(xml.sax.handler.feature_external_ges, True)
    return xml.dom.minidom.parseString(body, strict)
