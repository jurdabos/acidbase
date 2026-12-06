# Cross-language abecedary

The acidbase collation starts with controls, digits and punctuation in Zone P.
The A–Z families follow. Each begins with the Latin capital and lowercase
letters, then the variants in the order shown. After Z come the floating marks
and the Russian hard and soft signs. Characters outside the table sort after
all ranked characters, by Unicode code point.

The numbered entries give the order of the atoms. A slash between two letters
groups them at the same rank. The dotted circle makes a combining mark visible.
If a character occurs in more than one entry, the first entry determines its rank.
An em dash in the rank column marks a note without a sorting atom.

Edit the [packaged data](../src/acidbase/abecedary.json) to change a row.
The JSON arrays preserve the order of sections and the order of rows within each section.
Regenerate this reference with `python scripts/render_abecedary.py`.

## Languages and family assignments

The original inventory covers Danish (DA), German (DE), Spanish (ES), Ancient
Greek (GRC), Biblical Hebrew (HBO), Hindi (HI), Hittite (HIT, using Sumero-Akkadian
sign values), Hungarian (HU), Italian (IT), Latin (LA), Old Persian (PEO), Sanskrit
(SA), Thai (TH), Vietnamese (VN in the original annotations), Carian (XCR) and
Mandarin (ZH, through Hanyu Pinyin). English uses the basic Latin letters.

**Russian.** Each letter of the modern Russian alphabet has one rank, shared
by its uppercase and lowercase forms. Acidbase takes the first Latin base letter
of the ALA–LC romanization to select a family. Thus Р places `Русский рок`
under R, Ж (Zh) belongs to Z, Ё (Ë) to E, and Й (Ĭ), Ю (I͡u) and Я (I͡a) to I.
The hard sign Ъ and soft sign Ь have separate ranks in the final section.
[ALA–LC Russian romanization table (2012)][russian]

**Thai.** All 44 consonants have distinct ranks, including ฃ and ฅ. Their
syllable-initial forms in the Royal Thai General System of Transcription
determine the family, with Thai alphabet order within each family. ก (k) places
`กาลครั้งหนึ่ง` under K. Acidbase assigns ฑ to T for its initial *th* reading
(it can also be read *d*) and assigns the initial vowel carrier อ to A.
[UNGEGN Thai romanization table and notes][thai]

Five Thai vowels (เ แ โ ใ ไ) are written before their consonant. Where one
immediately precedes a Thai consonant, the sort key compares the consonant
first and the vowel second. Thus เก sorts under ก in the K family while the
displayed text retains its written order. [Unicode Collation Algorithm, §6.1.1][uca]

## Sorting a title by a supplied reading

For Japanese titles, a caller can supply a romanized reading for the whole
title. A reading can depend on the word and language in which a character
appears. For example, Japan’s National Diet Library gives ニホン ノ オンガク
for the title 日本の音楽. Its romanization, `Nihon no ongaku`, puts the title
in the N family. [National Diet Library title record][ndl]

```python
from acidbase.collation import abc_key

titles = ["Русский рок", "日本の音楽", "กาลครั้งหนึ่ง"]
readings = {"日本の音楽": "Nihon no ongaku"}
ordered = sorted(titles, key=lambda title: abc_key(readings.get(title, title)))
assert ordered == ["กาลครั้งหนึ่ง", "日本の音楽", "Русский рок"]
```

Han ideographs and kana without a supplied reading use the code-point fallback.
The reading affects comparison alone, so the result keeps each original title.

[russian]: https://www.loc.gov/catdir/cpso/romanization/russian.pdf
[thai]: https://arhiiv.eki.ee/wgrs/rom1_th.htm
[uca]: https://www.unicode.org/reports/tr10/
[ndl]: https://ndlsearch.ndl.go.jp/books/R100000039-I1761346

## Zone P

```text
0001  U+0000  NUL (null)
0002  U+0001  SOH (start of heading)
0003  U+0002  STX (start of text)
0004  U+0003  ETX (end of text)
0005  U+0004  EOT (end of transmission)
0006  U+0005  ENQ (enquiry)
0007  U+0006  ACK (acknowledge)
0008  U+0007  BEL (bell)
0009  U+0008  BS (backspace)
0010  U+0009  HT (tab)
0011  U+000A  LF (line feed)
0012  U+000B  VT (vertical tab)
0013  U+000C  FF (form feed)
0014  U+000D  CR (carriage return)
0015  U+000E  SO (shift out)
0016  U+000F  SI (shift in)
0017  U+0010  DLE (data link escape)
0018  U+0011  DC1 (device control 1)
0019  U+0012  DC2 (device control 2)
0020  U+0013  DC3 (device control 3)
0021  U+0014  DC4 (device control 4)
0022  U+0015  NAK (negative ack)
0023  U+0016  SYN (synchronous idle)
0024  U+0017  ETB (end of trans. block)
0025  U+0018  CAN (cancel)
0026  U+0019  EM (end of medium)
0027  U+001A  SUB (substitute)
0028  U+001B  ESC (escape)
0029  U+001C  FS (file separator)
0030  U+001D  GS (group separator)
0031  U+001E  RS (record separator)
0032  U+001F  US (unit separator)
0033  U+0020  SP (space)
0034  !  ASCII 33
0035  "  ASCII 34
0036  #  ASCII 35
0037  $  ASCII 36
0038  %  ASCII 37
0039  &  ASCII 38
0040  '  ASCII 39
0041  (  ASCII 40
0042  )  ASCII 41
0043  *  ASCII 42
0044  +  ASCII 43
0045  ,  ASCII 44
0046  -  ASCII 45
0047  .  ASCII 46
0048  /  ASCII 47
0049  0  ASCII 48
0050  1  ASCII 49
0051  2  ASCII 50
0052  3  ASCII 51
0053  4  ASCII 52
0054  5  ASCII 53
0055  6  ASCII 54
0056  7  ASCII 55
0057  8  ASCII 56
0058  9  ASCII 57
0059  :  ASCII 58
0060  ;  ASCII 59
0061  <  ASCII 60
0062  =  ASCII 61
0063  >  ASCII 62
0064  ?  ASCII 63
0065  ¿  ES opening question mark
0066  ¡  ES opening exclamation mark
0067  @  @ (at sign)
0068  [  ASCII 91
0069  \  ASCII 92
0070  ]  ASCII 93
0071  ^  ASCII 94
0072  _  ASCII 95
0073  `  ASCII 96
0074  {  ASCII 123
0075  |  ASCII 124
0076  }  ASCII 125
0077  ~  ASCII 126
0078  U+007F  DEL (delete)
```

## A

```text
0079  A
0080  a
0081  Á/á  HU ES VN
0082  À/à  IT VN
0083  Â/â  VN
0084  Ã/ã  VN
0085  Ä/ä  DE
0086  Å/å  DA
0087  Ă/ă  LA VN
0088  Ā/ā  LA; ZH pinyin 1st tone
0089  Æ/æ  DA LA
0090  Ǎ/ǎ  ZH pinyin 3rd tone
0091  Ằ/ằ  VN
0092  Ẳ/ẳ  VN
0093  Ẵ/ẵ  VN
0094  Ắ/ắ  VN
0095  Ặ/ặ  VN
0096  Ầ/ầ  VN
0097  Ẩ/ẩ  VN
0098  Ẫ/ẫ  VN
0099  Ấ/ấ  VN
0100  Ậ/ậ  VN
0101  Α/α  GRC
0102  Ᾱ/ᾱ  GRC long
0103  Ᾰ/ᾰ  GRC short
0104  Ά/ά  GRC
0105  Ὰ/ὰ  GRC
0106  Ἀ/ἀ  GRC smooth breathing
0107  Ἁ/ἁ  GRC rough breathing
0108  ᾼ/ᾳ  GRC iota subscript
0109  א  HBO alef
0110  ◌ַ  HBO short a
0111  ◌ָ  HBO long a / o
0112  ◌ֲ  HBO reduced a
0113  अ  SA HI short a
0114  आ  SA HI long aa
0115  ◌ा  SA HI matra aa
0116  ะ  TH short a
0117  า  TH long aa
0118  ◌ั  TH changing vowel form
0119  𐎠  PEO syllabic a
0120  𒀀  HIT phonetic a (Sumero-Akkadian value)
0121  𐊠  XCR provisional (Unicode assigns sound values)
0122  А/а  RU a
0123  อ  TH o ang, initial vowel carrier (filed under A)
```

## B

```text
0124  B
0125  b
0126  Β/β  GRC
0127  ב  HBO bet
0128  Б/б  RU b
0129  บ  TH bo baimai, initial b
```

## C

```text
0130  C
0131  c
0132  Ч/ч  RU ch
0133  จ  TH cho chan, initial ch
0134  ฉ  TH cho ching, initial ch
0135  ช  TH cho chang, initial ch
0136  ฌ  TH cho choe, initial ch
```

## D

```text
0137  D
0138  d
0139  Đ/đ  VN
0140  Δ/δ  GRC
0141  ד  HBO dalet
0142  Д/д  RU d
0143  ฎ  TH do chada, initial d
0144  ด  TH do dek, initial d
```

## E

```text
0145  E
0146  e
0147  É/é  HU IT ES VN
0148  È/è  IT VN
0149  Ê/ê  VN
0150  Ē/ē  LA
0151  Ĕ/ĕ  LA
0152  Ě/ě  ZH pinyin 3rd tone
0153  Ẻ/ẻ  VN
0154  Ẽ/ẽ  VN
0155  Ẹ/ẹ  VN
0156  Ề/ề  VN
0157  Ể/ể  VN
0158  Ễ/ễ  VN
0159  Ế/ế  VN
0160  Ệ/ệ  VN
0161  Ε/ε  GRC
0162  Έ/έ  GRC
0163  Ὲ/ὲ  GRC
0164  Ἐ/ἐ  GRC
0165  Ἑ/ἑ  GRC
0166  Η/η  GRC long e
0167  Ή/ή  GRC
0168  Ὴ/ὴ  GRC
0169  ῌ/ῃ  GRC iota subscript
0170  Ἠ/ἠ  GRC
0171  Ἡ/ἡ  GRC
0172  ה  HBO he
0173  ◌ֵ  HBO long e
0174  ◌ֶ  HBO short e
0175  ◌ְ  HBO neutral vowel
0176  ח  HBO het (kh)
0177  ए  SA HI e
0178  ◌े  SA HI matra e
0179  ऐ  SA HI ai
0180  ◌ै  SA HI matra ai
0181  เ  TH e
0182  แ  TH ae
0183  ใ  TH ai (in syllable-final position)
0184  ไ  TH ai (loanwords)
0185  𒂍  HIT phonetic e
   —    PEO has no independent e sign (uses i sign)
0186  Е/е  RU e
0187  Ё/ё  RU ë
0188  Э/э  RU ė
```

## F

```text
0189  F
0190  f
0191  Φ/φ  GRC (ph; ModGk f)
0192  Ф/ф  RU f
0193  ฝ  TH fo fa, initial f
0194  ฟ  TH fo fan, initial f
```

## G

```text
0195  G
0196  g
0197  Γ/γ  GRC
0198  ג  HBO gimel
0199  Г/г  RU g
```

## H

```text
0200  H
0201  h
0202  Χ/χ  GRC (kh; ModGk x)
0203  ה  HBO he (h)
0204  ः  SA HI final h
0205  ห  TH ho hip, initial h
0206  ฮ  TH ho nokhuk, initial h
```

## I

```text
0207  I
0208  i
0209  Í/í  HU IT ES VN
0210  Ì/ì  IT VN
0211  Î/î  IT (on i)
0212  Ī/ī  LA; ZH 1st tone
0213  Ĭ/ĭ  LA
0214  Ǐ/ǐ  ZH 3rd tone
0215  Ι/ι  GRC
0216  Ῐ/ῐ  GRC short
0217  Ῑ/ῑ  GRC long
0218  Ί/ί  GRC
0219  Ὶ/ὶ  GRC
0220  Ἰ/ἰ  GRC
0221  Ἱ/ἱ  GRC
0222  י  HBO yod (y)
0223  ◌ִ  HBO i
0224  इ  SA HI i
0225  ई  SA HI ii
0226  ◌ि  SA HI matra i
0227  ◌ी  SA HI matra ii
0228  ◌ิ  TH i
0229  ◌ี  TH ii
0230  𐎡  PEO syllabic i
0231  𒄿  HIT phonetic i
0232  И/и  RU i
0233  Й/й  RU ĭ
0234  Ю/ю  RU i͡u
0235  Я/я  RU i͡a
```

## J

```text
0236  J
0237  j
```

## K

```text
0238  K
0239  k
0240  Κ/κ  GRC
0241  כ  HBO kaf
0242  ך  HBO final kaf
0243  К/к  RU k
0244  Х/х  RU kh
0245  ก  TH ko kai, initial k
0246  ข  TH kho khai, initial kh
0247  ฃ  TH kho khuat, initial kh (obsolete)
0248  ค  TH kho khwai, initial kh
0249  ฅ  TH kho khon, initial kh (obsolete)
0250  ฆ  TH kho rakhang, initial kh
```

## L

```text
0251  L
0252  l
0253  Λ/λ  GRC
0254  ל  HBO lamed
0255  Л/л  RU l
0256  ล  TH lo ling, initial l
0257  ฬ  TH lo chula, initial l
```

## M

```text
0258  M
0259  m
0260  Μ/μ  GRC
0261  מ  HBO mem
0262  ם  HBO final mem
0263  ◌ं  SA HI nasal m
0264  М/м  RU m
0265  ม  TH mo ma, initial m
```

## N

```text
0266  N
0267  n
0268  Ñ/ñ  ES
0269  Ν/ν  GRC
0270  נ  HBO nun
0271  ן  HBO final nun
0272  Н/н  RU n
0273  ง  TH ngo ngu, initial ng
0274  ณ  TH no nen, initial n
0275  น  TH no nu, initial n
```

## O

```text
0276  O
0277  o
0278  Ó/ó  HU IT ES VN
0279  Ö/ö  HU DE
0280  Ő/ő  HU long
0281  Ø/ø  DA
0282  Ò/ò  IT VN
0283  Õ/õ  VN
0284  Ō/ō  LA; ZH 1st tone
0285  Ŏ/ŏ  LA
0286  Ǒ/ǒ  ZH 3rd tone
0287  Œ/œ  LA medieval
0288  Ỏ/ỏ  VN
0289  Ọ/ọ  VN
0290  Ồ/ồ  VN
0291  Ổ/ổ  VN
0292  Ỗ/ỗ  VN
0293  Ố/ố  VN
0294  Ộ/ộ  VN
0295  Ờ/ờ  VN
0296  Ở/ở  VN
0297  Ỡ/ỡ  VN
0298  Ớ/ớ  VN
0299  Ợ/ợ  VN
0300  Ο/ο  GRC short o
0301  Ό/ό  GRC
0302  Ὸ/ὸ  GRC
0303  Ὀ/ὀ  GRC
0304  Ὁ/ὁ  GRC
0305  Ω/ω  GRC long o
0306  Ώ/ώ  GRC
0307  Ὼ/ὼ  GRC
0308  Ὠ/ὠ  GRC
0309  Ὡ/ὡ  GRC
0310  ῼ/ῳ  GRC iota subscript
0311  ע  HBO ayin (historical source of Gr omicron)
0312  ◌ֹ  HBO long o
0313  ओ  SA HI o
0314  ◌ो  SA HI matra o
0315  औ  SA HI au
0316  ◌ौ  SA HI matra au
0317  โ  TH o
0318  О/о  RU o
```

## P

```text
0319  P
0320  p
0321  Π/π  GRC
0322  Ψ/ψ  GRC (ps)
0323  פ  HBO pe (p/f)
0324  ף  HBO final pe
0325  П/п  RU p
0326  ป  TH po pla, initial p
0327  ผ  TH pho phung, initial ph
0328  พ  TH pho phan, initial ph
0329  ภ  TH pho samphao, initial ph
```

## Q

```text
0330  Q
0331  q
0332  ק  HBO qof (q/k)
```

## R

```text
0333  R
0334  r
0335  Ρ/ρ  GRC
0336  Ῥ/ῥ  GRC (rh)
0337  ר  HBO resh
0338  ऋ  SA vocalic r
0339  ◌ृ  SA matra vocalic r
0340  ॠ  SA long vocalic r
0341  ◌ॄ  SA matra vocalic rr
0342  Р/р  RU r
0343  ร  TH ro rua, initial r
```

## S

```text
0344  S
0345  s
0346  Σ/σ  GRC
0347  ς  GRC final form
0348  ס  HBO samekh
0349  ש  HBO shin (sh)
0350  ß  DE sharp s (sorts as ss)
0351  С/с  RU s
0352  Ш/ш  RU sh
0353  Щ/щ  RU shch
0354  ซ  TH so so, initial s
0355  ศ  TH so sala, initial s
0356  ษ  TH so rusi, initial s
0357  ส  TH so sua, initial s
```

## T

```text
0358  T
0359  t
0360  Τ/τ  GRC
0361  Θ/θ  GRC (th)
0362  ט  HBO tet
0363  ת  HBO tav
0364  צ  HBO tsadi (ts)
0365  ץ  HBO final tsadi
0366  Т/т  RU t
0367  Ц/ц  RU t͡s
0368  ฏ  TH to patak, initial t
0369  ฐ  TH tho than, initial th
0370  ฑ  TH tho nangmontho, initial th or d (filed under T)
0371  ฒ  TH tho phuthao, initial th
0372  ต  TH to tao, initial t
0373  ถ  TH tho thung, initial th
0374  ท  TH tho thahan, initial th
0375  ธ  TH tho thong, initial th
```

## U

```text
0376  U
0377  u
0378  Ú/ú  HU IT ES VN
0379  Ü/ü  HU DE ES; ZH umlaut
0380  Ű/ű  HU long
0381  Ù/ù  IT VN
0382  Ũ/ũ  VN
0383  Ū/ū  LA; ZH 1st tone
0384  Ŭ/ŭ  LA
0385  Ǔ/ǔ  ZH 3rd tone
0386  Ủ/ủ  VN
0387  Ụ/ụ  VN
0388  Ư/ư  VN
0389  Ừ/ừ  VN
0390  Ử/ử  VN
0391  Ữ/ữ  VN
0392  Ứ/ứ  VN
0393  Ự/ự  VN
0394  Υ/υ  GRC (u/y)
0395  Ύ/ύ  GRC
0396  ὺ/ὺ  GRC
0397  Ὑ/ὑ  GRC (rough breathing only)
0398  Ῠ/ῠ  GRC short
0399  Ῡ/ῡ  GRC long
0400  ◌ֻ  HBO u
0401  ◌ּ  HBO dagesh; shuruk after vav
0402  उ  SA HI u
0403  ऊ  SA HI uu
0404  ◌ु  SA HI matra u
0405  ◌ू  SA HI matra uu
0406  ◌ุ  TH u
0407  ◌ู  TH uu
0408  ◌ึ  TH ue
0409  ◌ื  TH uee
0410  Ǖ/ǖ  ZH 1st tone
0411  Ǘ/ǘ  ZH 2nd tone
0412  Ǚ/ǚ  ZH 3rd tone
0413  Ǜ/ǜ  ZH 4th tone
0414  𐎢  PEO syllabic u
0415  𒌋  HIT phonetic u
0416  У/у  RU u
```

## V

```text
0417  V
0418  v
0419  ו  HBO vav (v/w; also o, u)
0420  В/в  RU v
```

## W

```text
0421  W
0422  w
0423  ว  TH wo waen, initial w
```

## X

```text
0424  X
0425  x
0426  Ξ/ξ  GRC (x)
```

## Y

```text
0427  Y
0428  y
0429  Ы/ы  RU y
0430  ญ  TH yo ying, initial y
0431  ย  TH yo yak, initial y
```

## Z

```text
0432  Z
0433  z
0434  Ζ/ζ  GRC (z)
0435  ז  HBO zayin
0436  Ж/ж  RU zh
0437  З/з  RU z
```

## Floating marks

```text
0438  ◌่  TH tone: monosyllabic common
0439  ◌้  TH tone: falling
0440  ◌๊  TH tone: high (only on long live syllables)
0441  ◌๋  TH tone: rising
0442  ◌ँ  SA HI nasalization after vowel
```

## Russian signs

```text
0443  Ъ/ъ  RU hard sign (ʺ)
0444  Ь/ь  RU soft sign (ʹ)
```

## Collation test string

Visible glyphs in order, one section per line.

```text
! " # $ % & ' ( ) * + , - . / 0 1 2 3 4 5 6 7 8 9 : ; < = > ? ¿ ¡ @ [ \ ] ^ _ ` { | } ~
A a Á/á À/à Â/â Ã/ã Ä/ä Å/å Ă/ă Ā/ā Æ/æ Ǎ/ǎ Ằ/ằ Ẳ/ẳ Ẵ/ẵ Ắ/ắ Ặ/ặ Ầ/ầ Ẩ/ẩ Ẫ/ẫ Ấ/ấ Ậ/ậ Α/α Ᾱ/ᾱ Ᾰ/ᾰ Ά/ά Ὰ/ὰ Ἀ/ἀ Ἁ/ἁ ᾼ/ᾳ א ◌ַ ◌ָ ◌ֲ अ आ ◌ा ะ า ◌ั 𐎠 𒀀 𐊠 А/а อ
B b Β/β ב Б/б บ
C c Ч/ч จ ฉ ช ฌ
D d Đ/đ Δ/δ ד Д/д ฎ ด
E e É/é È/è Ê/ê Ē/ē Ĕ/ĕ Ě/ě Ẻ/ẻ Ẽ/ẽ Ẹ/ẹ Ề/ề Ể/ể Ễ/ễ Ế/ế Ệ/ệ Ε/ε Έ/έ Ὲ/ὲ Ἐ/ἐ Ἑ/ἑ Η/η Ή/ή Ὴ/ὴ ῌ/ῃ Ἠ/ἠ Ἡ/ἡ ה ◌ֵ ◌ֶ ◌ְ ח ए ◌े ऐ ◌ै เ แ ใ ไ 𒂍 Е/е Ё/ё Э/э
F f Φ/φ Ф/ф ฝ ฟ
G g Γ/γ ג Г/г
H h Χ/χ ה ः ห ฮ
I i Í/í Ì/ì Î/î Ī/ī Ĭ/ĭ Ǐ/ǐ Ι/ι Ῐ/ῐ Ῑ/ῑ Ί/ί Ὶ/ὶ Ἰ/ἰ Ἱ/ἱ י ◌ִ इ ई ◌ि ◌ी ◌ิ ◌ี 𐎡 𒄿 И/и Й/й Ю/ю Я/я
J j
K k Κ/κ כ ך К/к Х/х ก ข ฃ ค ฅ ฆ
L l Λ/λ ל Л/л ล ฬ
M m Μ/μ מ ם ◌ं М/м ม
N n Ñ/ñ Ν/ν נ ן Н/н ง ณ น
O o Ó/ó Ö/ö Ő/ő Ø/ø Ò/ò Õ/õ Ō/ō Ŏ/ŏ Ǒ/ǒ Œ/œ Ỏ/ỏ Ọ/ọ Ồ/ồ Ổ/ổ Ỗ/ỗ Ố/ố Ộ/ộ Ờ/ờ Ở/ở Ỡ/ỡ Ớ/ớ Ợ/ợ Ο/ο Ό/ό Ὸ/ὸ Ὀ/ὀ Ὁ/ὁ Ω/ω Ώ/ώ Ὼ/ὼ Ὠ/ὠ Ὡ/ὡ ῼ/ῳ ע ◌ֹ ओ ◌ो औ ◌ौ โ О/о
P p Π/π Ψ/ψ פ ף П/п ป ผ พ ภ
Q q ק
R r Ρ/ρ Ῥ/ῥ ר ऋ ◌ृ ॠ ◌ॄ Р/р ร
S s Σ/σ ς ס ש ß С/с Ш/ш Щ/щ ซ ศ ษ ส
T t Τ/τ Θ/θ ט ת צ ץ Т/т Ц/ц ฏ ฐ ฑ ฒ ต ถ ท ธ
U u Ú/ú Ü/ü Ű/ű Ù/ù Ũ/ũ Ū/ū Ŭ/ŭ Ǔ/ǔ Ủ/ủ Ụ/ụ Ư/ư Ừ/ừ Ử/ử Ữ/ữ Ứ/ứ Ự/ự Υ/υ Ύ/ύ ὺ/ὺ Ὑ/ὑ Ῠ/ῠ Ῡ/ῡ ◌ֻ ◌ּ उ ऊ ◌ु ◌ू ◌ุ ◌ู ◌ึ ◌ื Ǖ/ǖ Ǘ/ǘ Ǚ/ǚ Ǜ/ǜ 𐎢 𒌋 У/у
V v ו В/в
W w ว
X x Ξ/ξ
Y y Ы/ы ญ ย
Z z Ζ/ζ ז Ж/ж З/з
◌่ ◌้ ◌๊ ◌๋ ◌ँ
Ъ/ъ Ь/ь
```
