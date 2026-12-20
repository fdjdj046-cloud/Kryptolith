"""Generate an original multi-resolution Kryptolith K/crystal icon (no dependencies)."""
from pathlib import Path
import argparse
import struct
import zlib

def polygon(x, y, points):
    inside = False
    for i, (ax, ay) in enumerate(points):
        bx, by = points[(i + 1) % len(points)]
        if (ay > y) != (by > y) and x < (bx-ax)*(y-ay)/(by-ay)+ax:
            inside = not inside
    return inside

def sample(x, y):
    # Rounded dark navy tile.
    cx = min(max(x, .12), .88)
    cy = min(max(y, .12), .88)
    if (x-cx)**2+(y-cy)**2 > .12**2:
        return (0,0,0,0)
    # Subtle blue gradient and a faceted, angular turquoise K.
    base = (12+int(9*(1-y)), 22+int(10*(1-y)), 35+int(18*(1-y)), 255)
    facets = [
        ([(.25,.18),(.39,.25),(.39,.75),(.25,.82)], (38,203,175,255)),
        ([(.40,.46),(.65,.20),(.80,.25),(.53,.53)], (90,255,214,255)),
        ([(.43,.55),(.53,.49),(.81,.75),(.66,.82)], (44,180,255,255)),
        ([(.25,.18),(.39,.25),(.33,.31),(.25,.28)], (150,255,230,255)),
    ]
    for points,color in reversed(facets):
        if polygon(x,y,points):
            return color
    return base

def rgba(size):
    data = bytearray()
    for y in range(size):
        for x in range(size):
            vals=[sample((x+(a+.5)/3)/size, (y+(b+.5)/3)/size) for a in range(3) for b in range(3)]
            al=sum(v[3] for v in vals)
            data.extend([round(sum(v[c]*v[3] for v in vals)/al) if al else 0 for c in range(3)] + [round(al/9)])
    return bytes(data)

def png(size, pixels):
    def chunk(name,data):
        return struct.pack(">I",len(data))+name+data+struct.pack(">I",zlib.crc32(name+data)&0xffffffff)
    rows=b"".join(b"\x00"+pixels[i*size*4:(i+1)*size*4] for i in range(size))
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",size,size,8,6,0,0,0))+chunk(b"IDAT",zlib.compress(rows,9))+chunk(b"IEND",b"")

def dib(size, p):
    b=bytearray()
    for y in reversed(range(size)):
        for x in range(size):
            i=(y*size+x)*4
            r,g,blue,a=p[i:i+4]
            b.extend((blue,g,r,a))
    stride=((size+31)//32)*4
    mask=bytearray(stride*size)
    for yy,y in enumerate(reversed(range(size))):
        for x in range(size):
            if p[(y*size+x)*4+3]==0:
                mask[yy*stride+x//8] |= 1<<(7-x%8)
    return struct.pack("<IiiHHIIiiII",40,size,size*2,1,32,0,len(b),0,0,0,0)+b+mask

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("out",type=Path)
    args=ap.parse_args()
    sizes=[16,24,32,48,64,128,256]
    images=[]
    for size in sizes:
        p=rgba(size)
        images.append(png(size,p) if size==256 else dib(size,p))
        if size==256:
            args.out.with_suffix(".png").write_bytes(png(size,p))
    header=struct.pack("<HHH",0,1,len(sizes))
    offset=6+16*len(sizes)
    entries=[]
    for size, data in zip(sizes,images):
        side=0 if size==256 else size
        entries.append(struct.pack("<BBBBHHII",side,side,0,0,1,32,len(data),offset))
        offset+=len(data)
    args.out.write_bytes(header+b"".join(entries)+b"".join(images))

if __name__=="__main__":
    main()
