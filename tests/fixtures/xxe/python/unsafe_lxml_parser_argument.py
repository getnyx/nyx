# Unsafe: an lxml parser built with resolve_entities=True is passed to
# etree.fromstring with tainted XML.
from lxml import etree
from flask import request


def handle():
    body = request.args.get("xml")
    parser = etree.XMLParser(resolve_entities=True)
    return etree.fromstring(body, parser)
