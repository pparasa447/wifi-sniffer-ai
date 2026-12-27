"""Read-only MCP interface over sanitized summary data, no arbitrary capture paths."""
import json
from .reasoning import NOTES
def summarize_findings(report_json:str)->dict:
    if len(report_json)>200_000:raise ValueError("summary too large")
    r=json.loads(report_json)
    if not isinstance(r,dict) or r.get("schema_version")!=1:raise ValueError("expected version 1 report")
    # Only return known codes and numeric reference IDs; do not echo arbitrary input.
    findings=[]
    for f in r.get("findings",[])[:50]:
        if isinstance(f,dict) and f.get("code") in NOTES:
            refs=[n for n in f.get("frame_refs",[])[:50] if type(n) is int and 0<n<=100000]
            findings.append({"code":f["code"],"note":NOTES[f["code"]],"frame_refs":refs})
    return {"findings":findings}
def main():
    try:from mcp.server.fastmcp import FastMCP
    except ImportError:raise SystemExit("install optional MCP dependencies: pip install -e '.[mcp]'")
    server=FastMCP("wifi-sniffer-ai")
    server.tool()(summarize_findings)
    server.run(transport="stdio")
if __name__=="__main__":main()
