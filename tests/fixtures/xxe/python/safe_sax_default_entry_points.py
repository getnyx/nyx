# Safe: these entry points parse with a parser of their own, which leaves
# external general entities off.
import xml.dom.minidom
import xml.sax
from xml.sax.handler import ContentHandler
from flask import request


def handle_sax():
    body = request.args.get("xml")
    xml.sax.parseString(body, ContentHandler())


def handle_dom():
    body = request.args.get("xml")
    return xml.dom.minidom.parseString(body)
