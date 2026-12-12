"""Reproduce two animated, fictional walkthroughs from the admin UI."""
from functools import lru_cache
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
FONTS = [
    (Path("C:/Windows/Fonts/segoeui.ttf"), Path("C:/Windows/Fonts/segoeuib.ttf")),
    (Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"), Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf")),
]
W,H = 480,270
INK,SOFT,BLUE = "#173458","#4d6689","#1765d3"

@lru_cache
def font(size,bold=False):
    for pair in FONTS:
        if pair[bold].exists():
            return ImageFont.truetype(str(pair[bold]),size)
    return ImageFont.load_default(size=size)

def text(d,xy,value,size=12,color=INK,bold=False):
    d.text(xy,value,font=font(size,bold),fill=color)

def box(d,xy,fill="#f8fbff",outline="#bcd4f6",radius=8):
    d.rounded_rectangle(xy,radius=radius,fill=fill,outline=outline,width=1)

def btn(d,x,y,w,label,active=False):
    box(d,(x,y,x+w,y+23),BLUE if active else "#e6efff",BLUE if active else "#bdd3f3",6)
    d.text((x+w/2,y+11),label,font=font(10,True),fill="white" if active else "#244b7e",anchor="mm")

def line(d,x,y,w,caption,value):
    text(d,(x,y),caption,10,SOFT,True)
    box(d,(x,y+14,x+w,y+34),"#f7faff","#c7daef",5)
    text(d,(x+7,y+16),value,11)

def dashboard(d, vpn="VPN отключён", rule=False, active=None):
    box(d,(12,8,467,37),"#f5f9ff","#ffffff",8)
    box(d,(19,14,37,31),BLUE,BLUE,5)
    text(d,(23,14),"◈",11,"white",True)
    text(d,(44,15),"Тихий порт",13,INK,True)
    btn(d,343,12,115,"Экспорт данных")
    text(d,(14,44),"Подключения",23,INK,True)
    for x,name in ((14,"Подключения VPN"),(246,"Локальные порты")):
        box(d,(x,77,x+220,217))
        text(d,(x+10,88),name,13,INK,True)
    btn(d,139,84,69,"＋ Профиль",active=="vpn")
    btn(d,371,84,70,"＋ Правило",active=="ports")
    for x in (216,448):
        box(d,(x,88,x+14,102),"#edf5ff","#adc6e9",6)
        text(d,(x+4,88),"?",9,SOFT,True)
    box(d,(24,117,224,138),"#edf5ff","#e1ebf8",6)
    text(d,(33,120),vpn,11, "#216d56" if vpn=="VPN подключён" else SOFT)
    box(d,(24,146,224,181),"#f9fcff","#d6e6ff",6)
    text(d,(32,152),"Офисный VPN",11,INK,True)
    btn(d,141,151,77,"Подключить" if vpn!="VPN подключён" else "Отключить")
    if rule:
        box(d,(255,118,458,156),"#ffffff","#d5e5f8",7)
        text(d,(263,123),"Рабочий стол",11,INK,True)
        text(d,(263,139),"13389 → ВМ:3389 · через VPN",10,SOFT)
    else:
        text(d,(256,121),"Добавь правило проброса",11,SOFT)

def modal(im,title,bottom=220):
    im.alpha_composite(Image.new("RGBA",im.size,(28,52,88,92)))
    d=ImageDraw.Draw(im)
    box(d,(118,27,362,bottom),"#f5faff","#dce9fd",11)
    text(d,(132,38),title,17,INK,True)
    text(d,(343,39),"×",15,SOFT,True)
    return d

def pointer(d,x,y,click):
    if click:
        d.ellipse((x-10,y-10,x+10,y+10),outline="#69a8ff",width=2)
    shape=[(x,y),(x+4,y+17),(x+8,y+11),(x+13,y+17),(x+16,y+14),(x+11,y+8),(x+17,y+7)]
    d.polygon(shape,fill="white",outline="#183a67",width=2)

def scene(kind,stage,point,click):
    im=Image.new("RGBA",(W,H),"#e6f0ff")
    d=ImageDraw.Draw(im)
    if kind=="vpn":
        dashboard(d,"VPN подключён" if stage==4 else "VPN отключён",active="vpn" if stage==0 else None)
        if stage==1:
            d=modal(im,"Добавить VPN")
            line(d,132,64,216,"Название","Офисный VPN")
            box(d,(132,106,348,142),"#eaf4ff","#8cafe0",8)
            text(d,(140,111),"↑  Перенеси профиль",11,INK,True)
            text(d,(140,127),"или нажми Ctrl+V",10,SOFT)
            text(d,(132,151),"Логин и пароль",10,SOFT)
            box(d,(132,165,348,185),"#ffffff","#c8d9ef",5)
            text(d,(141,167),"Офисная учётная запись",10)
            btn(d,229,192,118,"Сохранить профиль",True)
        elif stage==3:
            d=modal(im,"Одноразовый код",169)
            text(d,(132,65),"Вставь код целиком через Ctrl+V",11,SOFT)
            for i in range(6):
                x=135+i*27+(13 if i>2 else 0)
                box(d,(x,86,x+23,114),"#ffffff","#8ab0e0",5)
                text(d,(x+7,90),str(i+1),13,INK,True)
            text(d,(214,88),"–",13,SOFT)
            btn(d,227,130,118,"Подтвердить",True)
        captions=[
            "1. Нажми «＋ Профиль»", "2. Перетащи файл или вставь текст и сохрани",
            "3. Нажми «Подключить»", "4. Вставь шесть цифр, если сервер их попросил",
            "VPN подключён. Одновременно активен один профиль.",
        ]
    else:
        dashboard(d,"VPN подключён",stage>=2,active="ports" if stage==0 else None)
        if stage==1:
            d=modal(im,"Правило проброса",223)
            line(d,132,64,120,"Подключение","Офисный VPN")
            line(d,262,64,86,"Протокол","TCP / UDP")
            line(d,132,105,100,"Локальный порт","13389")
            line(d,248,105,100,"Порт назначения","3389")
            line(d,132,146,216,"IPv4 назначения","192.0.2.10")
            btn(d,224,191,124,"Сохранить правило",True)
        if stage==3:
            d=modal(im,"Подключение RDP",172)
            line(d,132,70,216,"Компьютер в mstsc","127.0.0.1:13389")
            btn(d,222,133,125,"Подключить",True)
        captions=[
            "1. В «Локальных портах» нажми «＋ Правило»",
            "2. Укажи маршрут, локальный порт и назначение",
            "3. Сохрани: 127.0.0.1:13389 → ВМ:3389",
            "4. Открой локальный адрес в клиенте. TCP или UDP.",
        ]
    d=ImageDraw.Draw(im)
    box(d,(12,226,468,258),"#173a68","#173a68",7)
    d.text((240,242),captions[stage],font=font(12,True),fill="#f7fbff",anchor="mm")
    pointer(d,*point,click)
    return im.convert("RGB").quantize(colors=64)

def walk(kind,points):
    frames,durations=[],[]
    last=(50,42)
    for stage,point in enumerate(points):
        for k in range(1,6):
            x=round(last[0]+(point[0]-last[0])*k/5)
            y=round(last[1]+(point[1]-last[1])*k/5)
            frames.append(scene(kind,stage,(x,y),False))
            durations.append(65)
        frames.append(scene(kind,stage,point,True))
        durations.append(900 if stage<len(points)-1 else 1600)
        last=point
    frames[0].save(ROOT/"static"/f"help-{kind}.gif",save_all=True,
        append_images=frames[1:],duration=durations,loop=0,optimize=True,disposal=2)

walk("vpn",[(173,93),(289,200),(179,160),(277,141),(126,126)])
walk("ports",[(402,93),(280,203),(293,137),(282,143)])
