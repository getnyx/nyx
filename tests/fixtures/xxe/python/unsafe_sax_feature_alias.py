# Unsafe: the feature is named through an aliased handler module and
# enabled with the integer 1; pulldom parses with that parser.
from xml.dom import pulldom
from xml.sax import handler as sax_handler
from xml.sax import make_parser
from flask import request


def handle():
    body = request.form["doc"]
    reader = make_parser()
    reader.setFeature(sax_handler.feature_external_ges, 1)
    return pulldom.parseString(body, parser=reader)
