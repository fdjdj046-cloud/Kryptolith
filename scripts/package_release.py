"""Create explicitly selected flat release payloads and compare exact bytes.
No signing, installation, execution, archives extraction or overwrite.
Run from the source checkout using trusted built artifacts.
"""
import argparse,hashlib,json,pathlib,shutil,sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
def regular(p):
    if p.is_symlink() or not p.is_file():raise ValueError(f"Expected regular file: {p}")
    return p
def bundle(artifacts,output,role,platform):
    if role not in ("client","server") or platform not in ("linux","windows"):raise ValueError("Invalid role/platform")
    suffix=".exe" if platform=="windows" else ""
    library="kryptolith_sdk.dll" if platform=="windows" else "libkryptolith_sdk.so"
    binaries=["kryptolith-update"]+(["kryptolith-server"] if role=="server" else ["kryptolith","kryptolith-sign","kryptolith-device","kryptolith-kms"])
    files={n+suffix:artifacts/(n+suffix) for n in binaries}
    if role=="client":
        files[library]=artifacts/library
        for n in ["studio.py","bridge.py","theme.py","kms_console.py","update_center.py","requirements.txt"]:
            files[n]=ROOT/"apps"/"studio-qt"/n
    files["license.txt"]=ROOT/"LICENSE"
    for src in files.values():regular(src)
    output.mkdir(mode=0o700) # new only
    for name,src in sorted(files.items()):
        with regular(src).open("rb") as f,(output/name).open("xb") as out:shutil.copyfileobj(f,out)
    return hashes(output)
def hashes(directory):
    if directory.is_symlink() or not directory.is_dir():raise ValueError("Expected directory")
    result={}
    for p in sorted(directory.iterdir()):
        h=hashlib.sha256();size=0
        with regular(p).open("rb") as f:
            while chunk:=f.read(128*1024):h.update(chunk);size+=len(chunk)
        result[p.name]={"bytes":size,"sha256":h.hexdigest()}
    return result
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    pack=sub.add_parser("bundle");pack.add_argument("artifacts",type=pathlib.Path);pack.add_argument("output",type=pathlib.Path);pack.add_argument("role",choices=("client","server"));pack.add_argument("platform",choices=("linux","windows"))
    compare=sub.add_parser("compare");compare.add_argument("first",type=pathlib.Path);compare.add_argument("second",type=pathlib.Path)
    args=parser.parse_args()
    if args.action=="bundle":print(json.dumps(bundle(args.artifacts,args.output,args.role,args.platform),indent=2));return 0
    a,b=hashes(args.first),hashes(args.second)
    mismatches=[n for n in sorted(a.keys()|b.keys()) if a.get(n)!=b.get(n)]
    print(json.dumps({"identical":not mismatches,"file_count":len(a),"mismatches":mismatches},indent=2));return int(bool(mismatches))
if __name__=="__main__":
    try:sys.exit(main())
    except (OSError,ValueError) as e:print(e,file=sys.stderr);sys.exit(1)
