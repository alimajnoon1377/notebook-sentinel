from notebook_sentinel.reporters.json_reporter import render_json
from notebook_sentinel.reporters.markdown import render_markdown
from notebook_sentinel.reporters.sarif import render_sarif

REPORTERS = {
    "json": render_json,
    "markdown": render_markdown,
    "sarif": render_sarif,
}
