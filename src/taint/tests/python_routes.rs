//! `request.path` inside Flask views that only fixed rules reach.

use super::*;

#[test]
fn flask_request_path_in_fixed_rule_views_is_not_input() {
    let src = r#"
import os
from flask import Flask, request, redirect

app = Flask(__name__)

@app.route("/about")
def about():
    os.system("echo " + request.path)
    return "ok"

@app.route("/notes", methods=["POST"])
def notes():
    return redirect(request.path)

@app.get("/split")
def split_view():
    parts = request.path.split("/")
    name = parts[1]
    return open(name).read()

@app.route("/form", methods=["GET"])
def form_get():
    return form_post()

@app.route("/form", methods=["POST"])
def form_post():
    return open(request.path[1:]).read()
"#;
    assert_taint_clean("python", src);

    let factory = r#"
import os
import flask

def create_app():
    application = flask.Flask(__name__)

    @application.route("/health")
    def health():
        os.system("echo " + flask.request.path)
        return "ok"

    return application
"#;
    assert_taint_clean("python", factory);

    let aliased = r#"
from flask import Flask as Application, request as incoming

site = Application(__name__)

@site.post("/upload")
def upload():
    target = incoming.path[1:]
    return open(target).read()
"#;
    assert_taint_clean("python", aliased);
}

#[test]
fn flask_request_path_stays_input_when_a_variable_rule_may_reach_the_view() {
    let src = r#"
import os
from flask import Flask, request

app = Flask(__name__)

@app.route("/item/<name>")
def item(name):
    os.system("echo " + request.path)
    return "ok"

@app.route("/report")
@app.route("/report/<kind>")
def report(kind=None):
    os.system("echo " + request.path)
    return "ok"

def log_path():
    os.system("echo " + request.path)

@app.route("/home")
def home():
    log_path()
    return "ok"

@app.route("/plain")
def plain():
    os.system("echo " + request.path)
    return "ok"

@app.route("/plain/<rest>")
def plain_rest(rest):
    return plain()

@app.route("/loose", strict_slashes=False)
def loose():
    os.system("echo " + request.path)
    return "ok"

@app.before_request
def audit():
    os.system("echo " + request.path)

@app.route("/later")
def later():
    def run():
        os.system("echo " + request.path)
    return run

@app.route("/raw/\x3cname\x3e")
def raw():
    os.system("echo " + request.path)
    return "ok"

@app.route("/search")
def search():
    os.system("echo " + request.url)
    os.system("echo " + request.path + request.args.get("q", ""))
    return "ok"
"#;
    assert_eq!(
        lang_taint_sink_lines(src, "python"),
        [9, 15, 19, 28, 37, 42, 47, 52, 57, 58]
    );
}

#[test]
fn flask_request_path_stays_input_when_the_registration_is_not_visible() {
    // An application passed in or a blueprint can carry a variable prefix.
    let receivers = r#"
import os
from flask import Blueprint, request

pages = Blueprint("pages", __name__)

def init(site):
    @site.route("/status")
    def status():
        os.system("echo " + request.path)
        return "ok"

@pages.route("/team")
def team():
    os.system("echo " + request.path)
    return "ok"
"#;
    assert_eq!(lang_taint_sink_lines(receivers, "python"), [10, 15]);

    // The view is also registered, or replaced, outside its decorators.
    let registered = r#"
import os
from flask import Flask, request

app = Flask(__name__)

@app.route("/shared")
def shared():
    os.system("echo " + request.path)
    return "ok"

app.add_url_rule("/shared/<rest>", "shared_rest", shared)
"#;
    assert_eq!(lang_taint_sink_lines(registered, "python"), [9]);

    let escaped = r#"
import os
from flask import Flask, request
from auth import login_required

app = Flask(__name__)

@app.route("/admin")
@login_required
def admin():
    os.system("echo " + request.path)
    return "ok"

@app.route("/export")
def export():
    os.system("echo " + request.path)
    return "ok"

handlers = [export]
"#;
    assert_eq!(lang_taint_sink_lines(escaped, "python"), [11, 16]);

    let rewritten = r#"
import os
from flask import Flask, request

app = Flask(__name__)

@app.before_request
def rewrite():
    request.path = request.args.get("next", "/")

@app.route("/view")
def view():
    os.system("echo " + request.path)
    return "ok"
"#;
    assert_eq!(lang_taint_sink_lines(rewritten, "python"), [13]);
}

#[test]
fn flask_request_path_stays_input_when_rule_matching_is_customised() {
    // A custom rule class can match texts other than the literal rule.
    let rule_class = r#"
import os
from flask import Flask, request
from rules import LooseRule

app = Flask(__name__)
app.url_rule_class = LooseRule

@app.route("/about")
def about():
    os.system("echo " + request.path)
    return "ok"
"#;
    assert_eq!(lang_taint_sink_lines(rule_class, "python"), [11]);

    // A preprocessor registered by hand can drop variable parts before
    // the view is called.
    let preprocessors = r#"
import os
from flask import Flask, request

app = Flask(__name__)

def drop_tenant(endpoint, values):
    values.pop("tenant", None)

app.url_value_preprocessors.setdefault(None, []).append(drop_tenant)

@app.route("/about")
def about():
    os.system("echo " + request.path)
    return "ok"
"#;
    assert_eq!(lang_taint_sink_lines(preprocessors, "python"), [14]);
}
