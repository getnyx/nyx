# Safe: a fresh SAX parser leaves external general entities off, and
# nothing turns them on before the parse.
import xml.dom.minidom
import xml.sax
from flask import request


def handle():
    body = request.args.get("xml")
    parser = xml.sax.make_parser()
    return xml.dom.minidom.parseString(body, parser)
