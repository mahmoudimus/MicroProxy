# Ported upstream code in the standard library

Most `.star` files of MicroProxy's standard library come from
[starlarky](https://github.com/verygoodsecurity/starlarky), and many of those are hand ports of
Python libraries (and a few Starlark/Bazel files). This file records, for each ported file, which
upstream project and version it came from, and which starlarky commit MicroProxy's copy matches. It
is starlarky's `larky/src/main/resources/VENDORED.md` (starlarky #780, at v1.4.1, `758cc689`) cut
down to the files MicroProxy has; the pins, confidence levels and evidence are starlarky's, and
the full evidence for each pin is in that file.

Each ported file carries a one-line header pointing here:

    # Ported from <project> <version> (<git ref>): <upstream path>[, adapted for MicroProxy]. See microproxy-starlark/src/main/java/org/microproxy/thirdparty/larky/VENDORED.md.

"Adapted for MicroProxy" marks a file MicroProxy changed beyond starlarky's copy; the changes are
in comments marked "MicroProxy" in the file and listed below.

Paths are relative to `microproxy-starlark/src/main/resources/org/microproxy/starlark` (library)
or `microproxy-starlark/src/test/resources/org/microproxy/starlark` (tests).

## Columns

- **Version**, **Git ref**, **Confidence**: as in starlarky's file. *exact*: the file matches one
  upstream state; *likely*: the evidence limits it to a range, and the pin is the release the
  evidence favors or the one current when the port landed; *unknown*: the content does not tell
  versions apart. "A-B; pinned to C" means the content is consistent with A through B and the
  header names C.
- **starlarky**: the starlarky commits whose copy MicroProxy's file equals, ignoring the header
  line. `b0d93f7 = v1.4.1`: taken at `b0d93f7` and unchanged in starlarky through v1.4.1 apart
  from the header. `v1.4.1`: synced to v1.4.1 (new in, or changed by, the 1.4.1 port, issue
  #265). `b0d93f7, adapted`: starlarky's copy with MicroProxy changes; starlarky changed only the
  header through v1.4.1.

## Updating an entry

- Re-syncing a file from starlarky: update its **starlarky** cell. If starlarky changed the
  file's upstream pin, update the row and the header as starlarky did.
- Porting a new file from starlarky: add a row and the header, taking both from starlarky's
  `VENDORED.md`.
- Changing a ported file for MicroProxy: mark the changes with a "MicroProxy" comment, add
  ", adapted for MicroProxy" to the header and say what changed under "MicroProxy changes".
- Writing a new MicroProxy module: list it under "MicroProxy originals".

## vendor/

| Path(s) | Upstream | Version | Git ref | Upstream path(s) | License | Confidence | starlarky | First added |
|---|---|---|---|---|---|---|---|---|
| `vendor/multidict.star`, `vendor/_multidict_core.star` | [multidict](https://github.com/aio-libs/multidict) | 4.7.6-5.1.0; pinned to **5.1.0** | [v5.1.0](https://github.com/aio-libs/multidict/tree/c3eed831bb8bb944bb329013b4fd4b02c66fbf18) | `multidict/_multidict_py.py` | Apache-2.0 | likely | v1.4.1 | starlarky #170 (native facade: #903) |
| `vendor/option/result.star`, `vendor/option/_result_core.star` | [option](https://github.com/MaT1g3R/option) | **1.0.3** (result.py docstrings unchanged since 0.3.0) | [d885a88](https://github.com/MaT1g3R/option/tree/d885a88d87404e59acad060bf635296bdc35fa93) | `option/result.py` | MIT | likely | v1.4.1 | starlarky #121 (`safe()` nesting: #795; `_result_core`: #903) |
| `vendor/luhn.star` | [luhn](https://github.com/mmcloughlin/luhn) | **0.2.0** | [0.2.0](https://github.com/mmcloughlin/luhn/tree/d6f3fa71072f99334a4c1d2a3f062fa93982797f) | `luhn.py` | MIT | likely | b0d93f7 = v1.4.1 | starlarky #125 |
| `vendor/elementtree/{_SimpleXMLTreeBuilderHelper,SimpleXMLTreeBuilder}.star` | ElementTree (effbot) | **1.2.6** | SimpleXMLTreeBuilder.py r1862 (no git) | `elementtree/SimpleXMLTreeBuilder.py` | HPND-style ElementTree license | likely | b0d93f7 = v1.4.1 | starlarky #124 (helper split in #226) |
| `vendor/asserts.star` | [assertpy](https://github.com/assertpy/assertpy) (+ bazel-skylib `unittest.bzl`) | **assertpy 1.1; skylib <= 1.0.3** | [assertpy 1.1](https://github.com/assertpy/assertpy/tree/b9ad7ee2d673a45f9a5b68c3b7aa2d077560bb7c) | `assertpy/*.py`; skylib `lib/unittest.bzl` | BSD-3-Clause (assertpy); Apache-2.0 (skylib) | likely | b0d93f7 = v1.4.1 | starlarky #10 |

## stdlib/

| Path(s) | Upstream | Version | Git ref | Upstream path(s) | License | Confidence | starlarky | First added |
|---|---|---|---|---|---|---|---|---|
| `stdlib/collections.star` | [bazel-skylib](https://github.com/bazelbuild/bazel-skylib) | 0.7.0-1.9.2; pinned to **1.0.3** | [1.0.3](https://github.com/bazelbuild/bazel-skylib/tree/2ec2e6d715e993d96ad6222770805b5bd25399ae) | `lib/collections.bzl` | Apache-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #5 |
| `stdlib/dicts.star` | bazel-skylib | 0.8.0-1.9.2; pinned to **1.0.3** | 1.0.3 | `lib/dicts.bzl` | Apache-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #10 |
| `stdlib/partial.star` | bazel-skylib | 0.6.0-1.9.2; pinned to **1.0.3** | 1.0.3 | `lib/partial.bzl` | Apache-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #10 |
| `stdlib/sets.star` | bazel-skylib | 1.0.3-1.9.2; pinned to **1.0.3** | 1.0.3 | `lib/new_sets.bzl` | Apache-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #5 |
| `stdlib/types.star` | bazel-skylib | 1.0.0-1.9.2; pinned to **1.0.3** | 1.0.3 | `lib/types.bzl` | Apache-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #10 |
| `stdlib/base64.star` | [CPython](https://github.com/python/cpython) | 3.3.3-3.3.7; pinned to **3.3.7** | [v3.3.7](https://github.com/python/cpython/tree/17bf6b4671ec02d80ad29b278639d5307baddeb5) | `Lib/base64.py` | PSF-2.0 | exact | b0d93f7 = v1.4.1 | starlarky #102 |
| `stdlib/_markupbase.star` | CPython | 3.10.0-3.13 (blob unchanged); pinned to **3.10.1** | [v3.10.1](https://github.com/python/cpython/tree/2cd268a3a9340346dd86b66db2e9b428b3f878fc) | `Lib/_markupbase.py` | PSF-2.0 | exact | b0d93f7 = v1.4.1 | starlarky #226 |
| `stdlib/hashlib.star` | CPython | 3.7.1-3.10; pinned to **3.9.5** | [v3.9.5](https://github.com/python/cpython/tree/0a7dcbdb13f1f2ab6e76e1cff47e80fb263f5da0) | `Lib/hashlib.py` | PSF-2.0 | likely | b0d93f7, adapted | starlarky #124 |
| `stdlib/io/{_io,StringIO}.star` | CPython | 2.7.x; pinned to **2.7.18** | [v2.7.18](https://github.com/python/cpython/tree/8d21aa21f2cbc6d50aab3f420bb23be1d081dac4) | `Lib/StringIO.py` (Python 2) | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #124 |
| `stdlib/operator.star`, `stdlib/_rich_compare.star` | CPython | 3.5-3.10; pinned to **3.9.5** | v3.9.5 | `Lib/operator.py` | PSF-2.0 | likely | v1.4.1 | starlarky #121 (`_rich_compare` split out in #903) |
| `stdlib/random.star` | CPython | 3.9.0-3.10.0; pinned to **3.9.6** | [v3.9.6](https://github.com/python/cpython/tree/db3ff76da19004f266b62e98a81bdfd322861436) | `Lib/random.py` | PSF-2.0 | likely | b0d93f7, adapted | starlarky #157 |
| `stdlib/reprlib.star` | CPython | 3.2-3.10; pinned to **3.9.6** | v3.9.6 | `Lib/reprlib.py` | PSF-2.0 | unknown | b0d93f7 = v1.4.1 | starlarky #157 |
| `stdlib/string.star` | CPython | 2.7.x; pinned to **2.7.18** | v2.7.18 | `Lib/string.py` (Python 2) | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #124 |
| `stdlib/textwrap.star` | CPython | 3.10.0-3.10.4; pinned to **3.10.4** | [v3.10.4](https://github.com/python/cpython/tree/9d38120e335357a3b294277fd5eff0a10e46e043) | `Lib/textwrap.py` | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #255 |
| `stdlib/bz2.star` | CPython | 3.10.1-3.12; pinned to **3.10.4** | v3.10.4 | `Lib/bz2.py` | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #255 |
| `stdlib/urllib/parse.star` | CPython | **3.9.6** | v3.9.6 | `Lib/urllib/parse.py` | PSF-2.0 | exact | v1.4.1 | starlarky #126 (native helpers: #903, #904) |
| `stdlib/urllib/request.star` | CPython | 3.9.7-3.10.1; pinned to **3.10.1** | v3.10.1 | `Lib/urllib/request.py` | PSF-2.0 | likely | v1.4.1 | starlarky #10 (reworked in #231; native `Request`: #904) |
| `stdlib/uuid.star` | CPython | 3.7-3.10; pinned to **3.10.0** | [v3.10.0](https://github.com/python/cpython/tree/b494f5935c92951e75597bfe1c8b1f3112fec270) | `Lib/uuid.py` | PSF-2.0 | likely | b0d93f7, adapted | starlarky #190 |
| `stdlib/xml/etree/{ElementPath,ElementTree}.star` | CPython | 3.10.0a3-3.10.0a5; pinned to **3.10.0a5** | [v3.10.0a5](https://github.com/python/cpython/tree/b0478d738a30ca6a1a57e059156e7445612f2828) | `Lib/xml/etree/{ElementPath,ElementTree}.py` | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #124 |
| `stdlib/xmllib.star` | CPython | 2.7.x; pinned to **2.7.18** | v2.7.18 | `Lib/xmllib.py` (Python 2) | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #124 |
| `stdlib/zipfile.star` | CPython | 3.11.0-3.11.3; pinned to **3.11.3** | [v3.11.3](https://github.com/python/cpython/tree/f3909b8bc83675b7ab093dbc558e677558d8e718) | `Lib/zipfile.py` | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #332 |
| `stdlib/enum.star` | CPython | **3.9 branch 5a8ddcc** | [5a8ddcc](https://github.com/python/cpython/tree/5a8ddcc4524dca3880d7fc2818814ffae1cfb8a2) | `Lib/enum.py` | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #124 |
| `stdlib/csv.star` | [backports.csv](https://github.com/ryanhiebert/backports.csv) | 1.0.5-1.0.7; pinned to **1.0.7** | 1.0.7 (PyPI sdist) | `src/backports/csv.py` | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #163 |

## Tests

| Path(s) | Upstream | Version | Git ref | Upstream path(s) | License | Confidence | starlarky | First added |
|---|---|---|---|---|---|---|---|---|
| `vendor_tests/multidict/test_mutable_multidict.star` | multidict | 4.7.6-5.1.0; pinned to **5.1.0** | v5.1.0 | `tests/test_mutable_multidict.py` | Apache-2.0 | likely | v1.4.1 | starlarky #170 |
| `vendor_tests/option/test_result.star` | option | **1.0.3** | d885a88 | `tests/test_result.py` | MIT | likely | b0d93f7 = v1.4.1 | starlarky #121 |
| `vendor_tests/luhn/test_luhn.star` | luhn | **0.2.0** | 0.2.0 | `test.py` | MIT | likely | b0d93f7 = v1.4.1 | starlarky #125 |
| `stdlib_tests/test_dicts.star` | bazel-skylib | 0.8.0-1.0.3; pinned to **1.0.3** | 1.0.3 | `tests/dicts_tests.bzl` | Apache-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #12 |
| `stdlib_tests/test_sets.star` | bazel-skylib | 0.7.0-1.9.2; pinned to **1.0.3** | 1.0.3 | `tests/new_sets_tests.bzl` | Apache-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #93 |
| `stdlib_tests/test_types.star` | bazel-skylib | 1.0.0-1.0.3; pinned to **1.0.3** | 1.0.3 | `tests/types_tests.bzl` | Apache-2.0 | likely | v1.4.1 | starlarky #90 |
| `stdlib_tests/test_struct.star` | CPython | 3.8.4-3.10; pinned to **3.9.2** | [v3.9.2](https://github.com/python/cpython/tree/1a79785e3e8fea80bcf6a800b45a04e06c787480) | `Lib/test/test_struct.py` | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #81 |
| `stdlib_tests/test_zlib.star` | CPython | 3.9.0-3.9.6; pinned to **3.9.6** | v3.9.6 | `Lib/test/test_zlib.py` | PSF-2.0 | likely | v1.4.1, adapted | starlarky #157 |
| `stdlib_tests/test_operator.star` | CPython | 3.8-3.10; pinned to **3.9.5** | v3.9.5 | `Lib/test/test_operator.py` | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #121 |
| `stdlib_tests/xml/etree/test_elementtree.star` | CPython | 3.9.0-3.10.0; pinned to **3.9.5** | v3.9.5 | `Lib/test/test_xml_etree.py` | PSF-2.0 | likely | b0d93f7 = v1.4.1 | starlarky #124 |
| `stdlib_tests/test_base64.star` | CPython | 3.1.3-3.9; pinned to **3.3.7** | v3.3.7 | `Lib/test/test_base64.py` | PSF-2.0 | unknown | b0d93f7 = v1.4.1 | starlarky #102 |
| `stdlib_tests/test_this.star` | CPython | 3.0.1-3.10 (blob unchanged); pinned to **3.9.6** | v3.9.6 | `Lib/this.py` | PSF-2.0 | exact | b0d93f7 = v1.4.1 | starlarky #161 |
| `stdlib_tests/test_uuid.star` | CPython | **main a02cb47** (not determined) | [a02cb47](https://github.com/python/cpython/blob/a02cb474f9c097c83cd444a47e9fb5f99b4aaf45/Lib/test/test_uuid.py) | `Lib/test/test_uuid.py` | PSF-2.0 | unknown | b0d93f7 = v1.4.1 | starlarky #190 |
| `stdlib_tests/urllib/test_parse.star` | CPython | **3.5+** (not determined) | - | `Lib/test/test_urlparse.py` | PSF-2.0 | unknown | v1.4.1 | starlarky #126 |
| `stdlib_tests/test_bytes.star` | [starlark-go](https://github.com/google/starlark-go) | **ebe61bd** (2021-02-12) | [ebe61bd](https://github.com/google/starlark-go/tree/ebe61bd709bf23d7baddbb34e79084d7d156be04) | `starlark/testdata/bytes.star` | BSD-3-Clause | likely | v1.4.1 | starlarky #71 |
| `stdlib_tests/test_binascii.star` | [Adafruit_CircuitPython_Binascii](https://github.com/adafruit/Adafruit_CircuitPython_Binascii) | 1.0-1.2.5; pinned to **1.2.5** | [1.2.5](https://github.com/adafruit/Adafruit_CircuitPython_Binascii/tree/1.2.5) | `examples/binascii_simpletest.py` | MIT | exact | b0d93f7 = v1.4.1 | starlarky #81 |

## starlarky originals

Written for starlarky, with no upstream project to pin; they carry no header. starlarky column as
above.

- Library: `stdlib/{binascii,builtins,compat,functools,itertools,math,struct}.star`,
  `stdlib/io/__init__.star`, `stdlib/xml/etree/__init__.star`, `vendor/escapes.star` (b0d93f7 =
  v1.4.1); `stdlib/larky.star` (v1.4.1); `stdlib/zlib.star` (v1.4.1, adapted);
  `vendor/six.star` (b0d93f7, adapted); `stdlib/re.star` (b0d93f7, adapted; starlarky's only
  change through v1.4.1 is #904's comment about its `-Dlarky.moduleCache` switch, not taken, see
  the Larky `README.md`).
- Tests: `stdlib_tests/{test_asserts,test_builtins,test_collections,test_csv,test_format_builtin,test_io,test_larky,test_larky_struct_eq,test_percent_format,test_python_builtins_compat,test_re_cpython,test_str_python,test_zipfile}.star`
  and `vendor_tests/test_escapes.star` (b0d93f7 = v1.4.1);
  `stdlib_tests/{test_codecs,test_json,test_property_descriptor}.star`,
  `stdlib_tests/urllib/test_request.star`, `vendor_tests/multidict/test_multidict_facade.star`
  and `vendor_tests/option/test_safe_nesting.star` (v1.4.1);
  `stdlib_tests/{test_larky_struct_callbacks,test_random}.star` (v1.4.1, adapted);
  `stdlib_tests/test_hashlib.star` (b0d93f7, adapted); `stdlib_tests/test_re.star` (b0d93f7;
  v1.4.1's `re2j` test is not taken, see the Larky `README.md`).

## MicroProxy changes

Marked "MicroProxy" in each file, except the one-name docstring change in
`test_larky_struct_callbacks.star`.

- `stdlib/hashlib.star`: digests from the JDK (`@stdlib//jhashlib`, `HashlibModule`) instead of
  the BouncyCastle-backed `Crypto.Hash` modules; no BLAKE2 or SHAKE.
- `stdlib/random.star`: the generator is `@stdlib//jrandom` (`RandomModule`, `SecureRandom`)
  instead of `jcrypto`'s `Random`.
- `stdlib/uuid.star`: `bytes_to_long`/`long_to_bytes` written in the file and `uuid4` drawn from
  `random.urandom`, instead of `@vendor//Crypto/Util/number` and `@vendor//Crypto/Random`.
- `stdlib/re.star`: patterns run on `java.util.regex` (`@stdlib//jregex`) instead of RE2, and
  the `matcher` field is not exposed.
- `stdlib/zlib.star`: the inflate buffer is no bigger than `max_length`.
- `vendor/six.star`: `tobytes`/`tostr` written in the file instead of loaded from
  `@vendor//Crypto/Util/py3compat`.
- `stdlib_tests/test_hashlib.star`: BLAKE2 and SHAKE split into their own test (an expected
  failure in `StarlarkyStdlibTest`).
- `stdlib_tests/test_random.star`: the size limit tests use MicroProxy's 16 MiB per call.
- `stdlib_tests/test_zlib.star`: the gzip payload names a neutral host (recompressed with
  CPython's zlib), and the random buffer comment names MicroProxy's limit.
- `stdlib_tests/test_larky_struct_callbacks.star`: the docstring names
  `StarlarkThread.current()` for starlarky's `CurrentEvaluation`.

## MicroProxy originals

- `stdlib/hmac.star`: Python's `hmac` over `@stdlib//jhashlib`.
- Natives in `org.microproxy.starlark.stdlib`: `JsonModule` (`@stdlib//json`), `HashlibModule`
  (`jhashlib`), `RandomModule` (`jrandom`); and the rewritten `RegexModule` (`jregex`) in the
  Larky runtime.
- Tests: `microproxy_tests/{test_hashlib_jdk,test_re_java}.star`, and the loader fixtures in
  `vendor/microproxy_test/` (test resources).

## Notes

- multidict: the multidicts and their proxies are implemented in Java (`LarkyMultiDict`);
  `vendor/_multidict_core.star` is their facade, re-exported by `vendor/multidict.star`. Each
  multidict counts its own version.
- option: an interface and docstring port of `option/result.py` (`Ok`/`Err` only); the
  implementation is Larky's Java `Result`.
- bazel-skylib: only parts of these files are skylib; the rest (for example Python-style `Set()`
  and `collections.namedtuple`) is starlarky's.
- CPython: `urllib/parse.star` lacks CPython's later CVE fixes (3.9.17+: C0 control stripping,
  bracketed host checks). `urllib/request.star` keeps only CPython's docstrings and structure;
  `hashlib.star` and `random.star` take only their module docstrings from CPython; `io/_io.star`
  and `string.star` start from Python 2 modules.
- `stdlib/re.star` and `stdlib/binascii.star` (starlarky originals) carry CPython docstrings.

## Licensing

Collected by starlarky while pinning, restricted to MicroProxy's files; nothing here has been
changed.

- Upstream has a per-file copyright or license header that the file lacks:
  `stdlib/textwrap.star` (CPython, PSF-2.0); `vendor/option/{result,_result_core}.star` and
  `vendor_tests/option/test_result.star` (option, MIT);
  `vendor/elementtree/_SimpleXMLTreeBuilderHelper.star` (ElementTree license);
  `vendor/asserts.star` (assertpy BSD-3-Clause, skylib Apache-2.0); `stdlib_tests/test_dicts.star`
  (skylib, Apache-2.0).
- Upstream has no per-file header (its license is in its repository) and neither does the file:
  `stdlib/{_markupbase,base64,bz2,enum,operator,random,reprlib,string,uuid,xmllib,zipfile}.star`,
  `stdlib/io/{_io,StringIO}.star`, `stdlib/urllib/{parse,request}.star`,
  `stdlib_tests/{test_base64,test_operator,test_struct,test_this,test_zlib}.star` and
  `stdlib_tests/xml/etree/test_elementtree.star` (CPython, PSF-2.0); `stdlib/csv.star`
  (backports.csv, PSF-2.0); `vendor/{multidict,_multidict_core}.star` and
  `vendor_tests/multidict/test_mutable_multidict.star` (multidict, Apache-2.0); `vendor/luhn.star`
  (luhn, MIT); `stdlib_tests/test_bytes.star` (starlark-go, BSD-3-Clause).
- Not checked by starlarky (no local copy of upstream): `vendor_tests/luhn/test_luhn.star`,
  `stdlib_tests/test_uuid.star`, `stdlib_tests/urllib/test_parse.star`,
  `stdlib_tests/test_binascii.star` (which drops upstream's SPDX MIT header).

## Known divergences

- `vendor/luhn.star`: `generate()` returns `10 - (sum % 10)` without upstream's final `% 10`, so
  it returns 10 where luhn 0.2.0 returns 0 (starlarky found this for 9,999 of the inputs
  `'1'`..`'99999'`, exactly those where upstream returns 0). Kept as starlarky has it.
