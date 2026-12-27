import argparse,json,sys
from pathlib import Path
from .analyze import analyze_capture
from .reasoning import investigate

def main(argv=None):
    p=argparse.ArgumentParser(description="Offline metadata-only 802.11 capture analysis")
    p.add_argument("capture",help="authorized PCAP or PCAPNG")
    p.add_argument("--output",type=Path,help="JSON output file")
    p.add_argument("--ai",action="store_true",help="optional local LangGraph/Ollama hypothesis (never uploads capture)")
    a=p.parse_args(argv)
    try:
        result=analyze_capture(a.capture)
        if a.ai:result["ai"]=investigate(result)
        rendered=json.dumps(result,indent=2,allow_nan=False)
        if a.output:a.output.write_text(rendered+"\n")
        else:print(rendered)
    except (OSError,ValueError,RuntimeError) as exc:
        print(f"error: {exc}",file=sys.stderr);return 2
    return 0
if __name__=="__main__": raise SystemExit(main())
