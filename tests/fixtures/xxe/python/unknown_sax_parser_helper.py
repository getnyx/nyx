# A helper this file does not show may turn the feature on before the
# parse, so it is still reported.
import xml.dom.minidom
import xml.sax
from flask import request
from settings import configure_reader


def handle():
    body = request.args.get("xml")
    parser = xml.sax.make_parser()
    configure_reader(parser)
    return xml.dom.minidom.parseString(body, parser)
