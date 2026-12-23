"""Canonicalisation of hostnames, IPs, URLs. Stable asset identity depends on this file."""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

# Common multi-label public suffixes. Not the full PSL, but covers the usual bounty targets.
# Scope roots always take priority over this list (see apex_of).
_MULTI_SUFFIX = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in",
    "com.br", "net.br", "org.br", "gov.br", "com.mx", "com.ar", "com.co", "com.pe", "com.cn", "net.cn", "org.cn",
    "com.sg", "com.my", "com.hk", "com.tw", "com.tr", "com.sa", "com.eg", "com.ng", "co.za", "co.ke", "co.il",
    "co.kr", "or.kr", "com.ph", "com.vn", "com.pk", "com.bd", "com.np", "co.th", "co.id", "or.id",
    "com.ua", "com.pl", "com.ru", "co.uk", "eu.com", "us.com", "de.com", "uk.com",
    "github.io", "herokuapp.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com", "elasticbeanstalk.com",
    "appspot.com", "web.app", "firebaseapp.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "s3.amazonaws.com", "blob.core.windows.net", "trafficmanager.net", "cloudapp.azure.com", "akamaized.net",
}

_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9.\-_])((?:[A-Za-z0-9](?:[A-Za-z0-9\-_]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9\-]{1,62})(?![A-Za-z0-9\-])"
)
_IPV4_RE = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9\-_]{0,61}[a-z0-9_])?$")

DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}


def canon_domain(s):
    """Lowercase, strip scheme/port/path/trailing dot/leading wildcard, IDNA-encode. None if invalid."""
    if not s:
        return None
    s = s.strip().lower()
    if not s or s.startswith("#"):
        return None
    if "://" in s:
        try:
            s = urlsplit(s).hostname or ""
        except Exception:
            return None
    s = s.split("/")[0].split("?")[0]
    if s.startswith("*."):
        s = s[2:]
    if s.startswith("."):
        s = s[1:]
    if s.endswith("."):
        s = s[:-1]
    # strip :port but not IPv6
    if s.count(":") == 1:
        s = s.split(":")[0]
    if not s or canon_ip(s):
        return None
    try:
        s = s.encode("idna").decode("ascii")
    except Exception:
        return None
    labels = s.split(".")
    if len(labels) < 2:
        return None
    for lb in labels:
        if not lb or not _LABEL_RE.match(lb):
            return None
    if not re.match(r"^[a-z][a-z0-9\-]*$", labels[-1]):
        return None
    if len(s) > 253:
        return None
    return s


def canon_ip(s):
    if not s:
        return None
    s = s.strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def canon_cidr(s):
    if not s:
        return None
    try:
        return str(ipaddress.ip_network(s.strip(), strict=False))
    except ValueError:
        return None


def canon_url(s):
    """Return (canonical_url, host, port, scheme) or None.

    Canonical form: lowercase scheme+host, default port dropped, fragment dropped,
    query keys kept and sorted with values dropped (so /x?id=1 and /x?id=2 are one asset,
    while the raw observation still keeps the full URL).
    """
    if not s:
        return None
    s = s.strip()
    if not s or " " in s:
        return None
    if "://" not in s:
        s = "http://" + s
    try:
        p = urlsplit(s)
    except Exception:
        return None
    scheme = (p.scheme or "http").lower()
    if scheme not in ("http", "https"):
        return None
    host = p.hostname
    if not host:
        return None
    ip = canon_ip(host)
    if ip:
        host = f"[{ip}]" if ":" in ip else ip
    else:
        host = canon_domain(host)
        if not host:
            return None
    try:
        port = p.port
    except ValueError:
        return None
    if port is None:
        port = DEFAULT_PORTS.get(scheme, 80)
    netloc = host if port == DEFAULT_PORTS.get(scheme) else f"{host}:{port}"
    path = p.path or "/"
    path = re.sub(r"/{2,}", "/", path)
    keys = sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)})
    query = "&".join(keys)
    return urlunsplit((scheme, netloc, path, query, "")), host.strip("[]"), port, scheme


def url_full_normalised(s):
    """Light normalisation that keeps query values (used for the raw observation + crawling input)."""
    if "://" not in s:
        s = "http://" + s
    try:
        p = urlsplit(s.strip())
        q = urlencode(sorted(parse_qsl(p.query, keep_blank_values=True)))
        return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path or "/", q, ""))
    except Exception:
        return s


def apex_of(domain, roots=()):
    """Root domain. Scope roots win; otherwise registrable domain via a small suffix list."""
    d = canon_domain(domain)
    if not d:
        return None
    for r in sorted(roots, key=len, reverse=True):
        if d == r or d.endswith("." + r):
            return r
    labels = d.split(".")
    if len(labels) <= 2:
        return d
    last2 = ".".join(labels[-2:])
    last3 = ".".join(labels[-3:])
    if last2 in _MULTI_SUFFIX and len(labels) >= 3:
        return last3
    if last3 in _MULTI_SUFFIX and len(labels) >= 4:
        return ".".join(labels[-4:])
    return last2


# tokens like app.js / style.css / data.json look like hostnames to the regex; drop these "TLDs" in loose extraction
_EXT_TLDS = {"js", "css", "png", "jpg", "jpeg", "gif", "svg", "json", "xml", "html", "htm", "php", "map", "woff", "woff2",
             "ttf", "otf", "eot", "ico", "webp", "avif", "mp4", "mp3", "webm", "pdf", "txt", "md", "py", "ts", "tsx", "jsx", "vue",
             "scss", "less", "zip", "gz", "tar", "min", "exe", "dll", "yml", "yaml", "csv", "log", "class", "jar", "rb", "go",
             "java", "cs", "sh", "bak", "tmp", "lock", "wasm", "mjs", "cjs", "node", "test", "spec", "local", "internal", "example", "invalid"}


# TLDs accepted in *loose* extraction (free text, JS bodies). Any 2-letter ccTLD is accepted; longer TLDs must be listed.
_KNOWN_TLDS = set("""com net org edu gov mil int info biz name pro aero coop museum mobi travel jobs tel asia post xxx
app dev io ai me tv cc ly sh gg to ws xyz top site online tech store shop cloud digital live life world today news media
design agency studio group center solutions services systems network tools zone space fun club one plus run team work works
link click email pics blog page codes capital finance money bank insurance health care fitness energy legal law partners
ventures holdings foundation academy institute education school university college review reviews guru expert ninja rocks
cool wtf lol vip wiki host hosting domains website web software api cdn chat video audio music games game play social
community events tickets travel hotel hotels restaurant cafe bar pub pizza coffee wine beer food kitchen recipes farm garden
home house realty properties estate land city town country global international earth sport sports football soccer golf
baseball basketball hockey tennis bike run ski surf fish hunt outdoor outdoors gear fashion style beauty hair skin jewelry
watch watches shoes clothing toys kids baby family mom dad pet pets dog cat vet dental clinic doctor hospital pharmacy
medical health care lawyer attorney accountant tax loan loans credit card cards pay payment wallet exchange trade trading
market markets markets auto car cars moto bike taxi limo flights cruise cruises vacation vacations rentals rent apartments
gallery photo photos photography art museum theater theatre film movie movies tv radio press book books author poker
casino bet bingo lotto dating singles love wedding church bible faith charity ngo ong gives give foundation cash gold
diamonds boutique luxury deals discount sale coupons promo direct express fast now new best free cheap cool fyi how
tips help support care faq info guide blackfriday cyou icu monster buzz quest uno nrw ltd llc inc gmbh plc srl sarl bv
nyc london paris berlin tokyo moscow madrid barcelona amsterdam brussels vegas miami boston quebec sydney melbourne
africa asia eu arab bayern wales scot cymru irish swiss paris bzh alsace corsica""".split())
_CC_TLDS = set("""ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch
ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr
gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu
lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm
pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr
tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw""".split())
_SHORT_OK = {"t.co", "g.co", "j.mp", "x.co", "fb.me", "wa.me", "go.gl", "bit.ly", "ow.ly", "is.gd", "v.gd", "t.me", "a.co", "s3.amazonaws.com"}
_CODE_LABELS = set("""window document this self console math json object array string number boolean promise module exports require
process global globalthis navigator location event target props state config options data item items value values key keys
name type id result results response request error err res req el elem element node parent child children style classlist
length prototype constructor arguments args fn func callback cb ctx context obj arr str num val idx index i18n react angular
vue jquery lodash moment axios webpack babel npm yarn node util utils helpers helper lib libs src dist build public assets
static vendor vendors app apps api auth user users account accounts session storage local cookie cookies http https url
params query body headers header method status code message msg text html css js json xml form input button img image
images video audio canvas svg path file files dir folder env test tests spec mock mocks demo example sample tmp temp cache
log logs debug info warn warning errors exception page pages view views component components template templates model
models controller controllers service services store stores reducer reducers action actions hook hooks route routes router
link links menu nav footer footer header sidebar modal dialog popup toast alert prompt confirm layout grid row col cols
column columns table thead tbody tr td th list ul ol li span div p a b i u s em strong small big pre code""".split())


def extract_hosts(text):
    """Pull hostnames out of arbitrary text. Strict on purpose: minified JS is full of `e.target`-shaped tokens."""
    out = set()
    try:
        from urllib.parse import unquote
        text = unquote(text or "")          # https:%2F%2Fwww.example.com -> real URL, not "2fwww.example.com"
    except Exception:
        text = text or ""
    for m in _HOST_RE.finditer(text):
        d = canon_domain(m.group(1))
        if not d:
            continue
        labels = d.split(".")
        tld = labels[-1]
        if tld in _EXT_TLDS:
            continue
        if (len(tld) == 2 and tld not in _CC_TLDS) or (len(tld) != 2 and tld not in _KNOWN_TLDS):
            continue
        if len(labels) == 2 and len(tld) == 2 and d not in _SHORT_OK and (len(labels[0]) < 4 or any(ch.isdigit() for ch in labels[0])):
            continue   # b8.es, g0.mn, nz9.c4 - minified identifiers, not hosts
        if len(labels) == 2 and (len(labels[0]) <= 1 or labels[0] in _CODE_LABELS):
            continue
        if len(labels) >= 3 and labels[0] in _CODE_LABELS and labels[1] in _CODE_LABELS:
            continue   # document.body.style, window.location.href, ...
        if any(len(lb) <= 1 for lb in labels[:-1]) and len(labels) <= 3:
            continue
        out.add(d)
    return out


def extract_ipv4s(text):
    return {m.group(1) for m in _IPV4_RE.finditer(text or "")}


def service_canonical(host_or_ip, port):
    ip = canon_ip(host_or_ip)
    h = ip if ip else canon_domain(host_or_ip)
    if not h:
        return None
    if ip and ":" in ip:
        return f"[{ip}]:{int(port)}"
    return f"{h}:{int(port)}"
