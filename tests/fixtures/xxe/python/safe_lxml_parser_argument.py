# Safe: the lxml parser passed in is built with resolve_entities=False.
from lxml import etree
from flask import request


def handle():
    body = request.args.get("xml")
    parser = etree.XMLParser(resolve_entities=False)
    return etree.fromstring(body, parser)
