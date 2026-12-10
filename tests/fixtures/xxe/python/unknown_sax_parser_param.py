# A parser that arrives as a parameter may have any feature set, so the
# parse is still reported.
import xml.dom.minidom
from flask import request


def handle(parser):
    body = request.args.get("xml")
    return xml.dom.minidom.parseString(body, parser)
