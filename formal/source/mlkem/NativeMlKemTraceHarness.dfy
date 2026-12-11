include "../../crypto/NativeMlKem.dfy"

// Universal two-run source-observation harnesses over the actual executable
// NativeMlKem methods. In every check the two runs share only PUBLIC values:
// lengths, loop/vector indices, flags, widths and, for the declassified
// methods, the released value named in the precondition. Key, seed, message,
// coefficient and ciphertext contents are arbitrary and chosen independently.
// The traces must be equal; these are proofs over all such pairs, not samples.
//
// Declassification, stated as a precondition rather than hidden:
//   WipePolys                  the coefficient-array lengths Lengths(a) (public shape)
//   SamplePrefix               SampleKept(bytes) and SamplePattern(bytes): how many coefficients the
//                              840 XOF bytes give, and NativeSampling.Feed's acceptance pattern on them
//   Sample                     SampleRelease(rho,i,j), SamplePatternRelease(rho,i,j): the same, from rho
//   ExpandMatrix               MatrixRelease(rho), MatrixPatterns(rho): the nine entries' values
//   KeyGen, DecapsFromSeed     KeyGenRelease(seed), KeyGenPatterns(seed): those of rho = G(d||3)[..32], published
//                              in ek on success; on the RejectionLimit path no ek is published, so the kept
//                              counts and Feed patterns of entries 0..f of an UNPUBLISHED rho are released
//   DecodeKeyPart              KeyPartRelease(ek,i): first invalid coefficient of public-key part i
//   ParseWords                 KeyRelease(ek): the three released first-invalid indices
//   Parse, Encaps              KeyRelease(ek), ParseMatrixRelease(ek) and ParseMatrixPatterns(ek) of the public key ek
// Every other input is secret or treated as secret. In particular the
// decapsulation key, the ciphertext and the message are independent between
// the runs of CheckDecaps, CheckDecapsAndDestroy, CheckSelect and CheckEncaps.
//
// Implicit rejection (#117 V7): CheckSelect and CheckDecaps place no relation
// between the runs' ciphertexts and their re-encryptions, so they cover one
// run accepting (K) and the other rejecting (K-bar); CheckSelectMatchMismatch
// and CheckDecapsMatchMismatch state that pairing explicitly.
//
// Each Check method has exactly one assertion that a content-dependent trace can
// break: `assert t1 == t2`. replay.py requires a secrecy control to fail at the
// `assert t1 == t2` of its Check method and nowhere else.
//
// The key constructors are not Check methods: they have no trace output and
// their derived init traces are the constant [] (checked by the coverage plugin).
module NativeMlKemTraceHarness {
  import T = NativeTypes
  import N = NativeMlKem
  import S = KemSpec
  import C = CodecSpec
  import H = JdkHash

  // The spec-level implicit-rejection match bit: the ciphertext equals the
  // re-encryption of its own decryption. Used only to state the pairing.
  ghost predicate Matches(dk: S.SecretKey, c: seq<bv8>)
    requires S.ValidSecret(dk) && |c| == 1088
  {
    var m := S.Decrypt(dk.s,c); var g := H.G(m+dk.ek.hash);
    c == S.Encrypt(dk.ek,m,g[32..])
  }

  // ---------- wiping ----------

  method CheckWipeBytes(a1: array<bv8>, a2: array<bv8>)
    requires T.JavaLength(a1.Length) && a1.Length == a2.Length && a1 != a2
    modifies a1, a2
  {
    var t1 := N.WipeBytes(a1);
    var t2 := N.WipeBytes(a2);
    assert t1 == t2;
  }

  method CheckWipeInts(a1: array<T.I>, a2: array<T.I>)
    requires T.JavaLength(a1.Length) && a1.Length == a2.Length && a1 != a2
    modifies a1, a2
  {
    var t1 := N.WipeInts(a1);
    var t2 := N.WipeInts(a2);
    assert t1 == t2;
  }

  // Released: the coefficient-array lengths (the public shape).
  method CheckWipePolys(a1: array<array<T.I>>, a2: array<array<T.I>>)
    requires T.JavaLength(a1.Length) && forall i | 0 <= i < a1.Length :: T.JavaLength(a1[i].Length)
    requires T.JavaLength(a2.Length) && forall i | 0 <= i < a2.Length :: T.JavaLength(a2[i].Length)
    requires N.PolyObjects(a1) !! N.PolyObjects(a2)
    requires N.Lengths(a1) == N.Lengths(a2)
    modifies N.PolyObjects(a1), N.PolyObjects(a2)
  {
    var t1 := N.WipePolys(a1);
    var t2 := N.WipePolys(a2);
    assert t1 == t2;
  }

  // ---------- byte buffers ----------

  method CheckSlice(a1: array<bv8>, a2: array<bv8>, start: T.I, length: T.I)
    requires T.JavaLength(a1.Length) && a1.Length == a2.Length
    requires 0 <= start && 0 <= length && start as int + length as int <= a1.Length
  {
    var b1, t1 := N.Slice(a1,start,length);
    var b2, t2 := N.Slice(a2,start,length);
    assert t1 == t2;
  }

  method CheckJoin(a1: array<bv8>, b1: array<bv8>, a2: array<bv8>, b2: array<bv8>)
    requires T.JavaLength(a1.Length+b1.Length) && a1.Length == a2.Length && b1.Length == b2.Length
  {
    var c1, t1 := N.Join(a1,b1);
    var c2, t2 := N.Join(a2,b2);
    assert t1 == t2;
  }

  method CheckTag(a1: array<bv8>, tag1: bv8, a2: array<bv8>, tag2: bv8)
    requires a1.Length < 2147483647 && a1.Length == a2.Length
  {
    var b1, t1 := N.Tag(a1,tag1);
    var b2, t2 := N.Tag(a2,tag2);
    assert t1 == t2;
  }

  // Constant-time selection between K and K-bar: c, expected, candidate and
  // fallback are independent between the runs, so one run may match and the
  // other not.
  method CheckSelect(c1: array<bv8>, e1: array<bv8>, k1: array<bv8>, f1: array<bv8>,
                     c2: array<bv8>, e2: array<bv8>, k2: array<bv8>, f2: array<bv8>)
    requires c1.Length == 1088 && e1.Length == 1088 && k1.Length == 32 && f1.Length == 32
    requires c2.Length == 1088 && e2.Length == 1088 && k2.Length == 32 && f2.Length == 32
  {
    var r1, t1 := N.Select(c1,e1,k1,f1);
    var r2, t2 := N.Select(c2,e2,k2,f2);
    assert t1 == t2;
  }

  method CheckSelectMatchMismatch(c1: array<bv8>, e1: array<bv8>, k1: array<bv8>, f1: array<bv8>,
                                  c2: array<bv8>, e2: array<bv8>, k2: array<bv8>, f2: array<bv8>)
    requires c1.Length == 1088 && e1.Length == 1088 && k1.Length == 32 && f1.Length == 32
    requires c2.Length == 1088 && e2.Length == 1088 && k2.Length == 32 && f2.Length == 32
    requires c1[..] == e1[..] && c2[..] != e2[..]
  {
    var r1, t1 := N.Select(c1,e1,k1,f1);
    var r2, t2 := N.Select(c2,e2,k2,f2);
    assert r1[..] == k1[..] && r2[..] == f2[..];
    assert t1 == t2;
  }

  method CheckCopyInto(a1: array<bv8>, b1: array<bv8>, a2: array<bv8>, b2: array<bv8>, start: T.I)
    requires a1 != b1 && a2 != b2 && b1 != b2 && T.JavaLength(b1.Length)
    requires a1.Length == a2.Length && b1.Length == b2.Length
    requires 0 <= start && start as int+a1.Length <= b1.Length
    modifies b1, b2
  {
    var t1 := N.CopyInto(a1,b1,start);
    var t2 := N.CopyInto(a2,b2,start);
    assert t1 == t2;
  }

  // ---------- sampling (NativeSampling.Cbd2/Feed traces composed) ----------

  method CheckNoise(seed1: array<bv8>, seed2: array<bv8>, nonce: T.I)
    requires seed1.Length == 32 && seed2.Length == 32 && 0 <= nonce < 256
  {
    var r1, t1 := N.Noise(seed1,nonce);
    var r2, t2 := N.Noise(seed2,nonce);
    assert t1 == t2;
  }

  // Released: the number of kept 840-byte-prefix coefficients and Feed's acceptance pattern.
  method CheckSamplePrefix(b1: array<bv8>, b2: array<bv8>)
    requires b1.Length == 840 && b2.Length == 840
    requires N.SampleKept(b1[..]) == N.SampleKept(b2[..]) && N.SamplePattern(b1[..]) == N.SamplePattern(b2[..])
  {
    var r1, t1 := N.SamplePrefix(b1);
    var r2, t2 := N.SamplePrefix(b2);
    assert t1 == t2;
  }

  // Released: the rejection-sampling schedule of matrix entry (i,j) from rho.
  method CheckSample(rho1: array<bv8>, rho2: array<bv8>, i: T.I, j: T.I)
    requires rho1.Length == 32 && rho2.Length == 32 && 0 <= i < 3 && 0 <= j < 3
    requires N.SampleRelease(rho1[..],i as int,j as int) == N.SampleRelease(rho2[..],i as int,j as int)
    requires N.SamplePatternRelease(rho1[..],i as int,j as int) == N.SamplePatternRelease(rho2[..],i as int,j as int)
  {
    var r1, t1 := N.Sample(rho1,i,j);
    var r2, t2 := N.Sample(rho2,i,j);
    assert t1 == t2;
  }

  // Released: the nine schedules of the public matrix seed rho.
  method CheckExpandMatrix(rho1: array<bv8>, rho2: array<bv8>)
    requires rho1.Length == 32 && rho2.Length == 32
    requires N.MatrixRelease(rho1[..]) == N.MatrixRelease(rho2[..]) && N.MatrixPatterns(rho1[..]) == N.MatrixPatterns(rho2[..])
  {
    var r1, t1 := N.ExpandMatrix(rho1);
    var r2, t2 := N.ExpandMatrix(rho2);
    assert t1 == t2;
  }

  method CheckExpand(b1: array<bv8>, b2: array<bv8>, d: T.I)
    requires (d == 1 || d == 4 || d == 10) && b1.Length == 32*(d as int) && b2.Length == 32*(d as int)
  {
    var f1, t1 := N.Expand(b1,d);
    var f2, t2 := N.Expand(b2,d);
    assert t1 == t2;
  }

  method CheckNoiseVector(seed1: array<bv8>, seed2: array<bv8>, start: T.I, ntt: bool)
    requires seed1.Length == 32 && seed2.Length == 32 && 0 <= start <= 253
  {
    var a1, t1 := N.NoiseVector(seed1,start,ntt);
    var a2, t2 := N.NoiseVector(seed2,start,ntt);
    assert t1 == t2;
  }

  // ---------- polynomial vectors ----------

  method CheckEncodeVector(a1: array<array<T.I>>, a2: array<array<T.I>>, d: T.I)
    requires N.Vec(a1,3) && N.Vec(a2,3) && C.Width(d as int)
  {
    var r1, t1 := N.EncodeVector(a1,d);
    var r2, t2 := N.EncodeVector(a2,d);
    assert t1 == t2;
  }

  method CheckRow(a1: array<array<T.I>>, a2: array<array<T.I>>, i: T.I, transposed: bool)
    requires N.Vec(a1,9) && N.Vec(a2,9) && 0 <= i < 3
  {
    var r1, t1 := N.Row(a1,i,transposed);
    var r2, t2 := N.Row(a2,i,transposed);
    assert t1 == t2;
  }

  method CheckCopyInts(a1: array<T.I>, b1: array<T.I>, a2: array<T.I>, b2: array<T.I>)
    requires a1 != b1 && a2 != b2 && b1 != b2 && T.JavaLength(a1.Length)
    requires a1.Length == b1.Length && a2.Length == b2.Length && a1.Length == a2.Length
    modifies b1, b2
  {
    var t1 := N.CopyInts(a1,b1);
    var t2 := N.CopyInts(a2,b2);
    assert t1 == t2;
  }

  method CheckDotStep(x1: array<T.I>, a1: array<T.I>, b1: array<T.I>, x2: array<T.I>, a2: array<T.I>, b2: array<T.I>)
    requires T.Canonical(x1) && T.Canonical(a1) && T.Canonical(b1)
    requires T.Canonical(x2) && T.Canonical(a2) && T.Canonical(b2)
  {
    var r1, t1 := N.DotStep(x1,a1,b1);
    var r2, t2 := N.DotStep(x2,a2,b2);
    assert t1 == t2;
  }

  method CheckDot(a1: array<array<T.I>>, b1: array<array<T.I>>, a2: array<array<T.I>>, b2: array<array<T.I>>)
    requires N.Vec(a1,3) && N.Vec(b1,3) && N.Vec(a2,3) && N.Vec(b2,3)
  {
    var r1, t1 := N.Dot(a1,b1);
    var r2, t2 := N.Dot(a2,b2);
    assert t1 == t2;
  }

  method CheckRowProduct(a1: array<array<T.I>>, b1: array<array<T.I>>, e1: array<T.I>,
                         a2: array<array<T.I>>, b2: array<array<T.I>>, e2: array<T.I>,
                         i: T.I, transposed: bool, inverse: bool)
    requires N.Vec(a1,9) && N.Vec(b1,3) && T.Canonical(e1)
    requires N.Vec(a2,9) && N.Vec(b2,3) && T.Canonical(e2) && 0 <= i < 3
  {
    var r1, t1 := N.RowProduct(a1,b1,e1,i,transposed,inverse);
    var r2, t2 := N.RowProduct(a2,b2,e2,i,transposed,inverse);
    assert t1 == t2;
  }

  method CheckMatrixProduct(a1: array<array<T.I>>, b1: array<array<T.I>>, e1: array<array<T.I>>,
                            a2: array<array<T.I>>, b2: array<array<T.I>>, e2: array<array<T.I>>,
                            transposed: bool, inverse: bool)
    requires N.Vec(a1,9) && N.Vec(b1,3) && N.Vec(e1,3)
    requires N.Vec(a2,9) && N.Vec(b2,3) && N.Vec(e2,3)
  {
    var r1, t1 := N.MatrixProduct(a1,b1,e1,transposed,inverse);
    var r2, t2 := N.MatrixProduct(a2,b2,e2,transposed,inverse);
    assert t1 == t2;
  }

  // ---------- key generation ----------

  method CheckKeyMaterial(a1: array<array<T.I>>, sigma1: array<bv8>, a2: array<array<T.I>>, sigma2: array<bv8>)
    requires N.Vec(a1,9) && sigma1.Length == 32 && N.Vec(a2,9) && sigma2.Length == 32
  {
    var s1, u1, t1 := N.KeyMaterial(a1,sigma1);
    var s2, u2, t2 := N.KeyMaterial(a2,sigma2);
    assert t1 == t2;
  }

  method CheckEncodePublic(v1: array<array<T.I>>, rho1: array<bv8>, v2: array<array<T.I>>, rho2: array<bv8>)
    requires N.Vec(v1,3) && rho1.Length == 32 && N.Vec(v2,3) && rho2.Length == 32
  {
    var e1, h1, t1 := N.EncodePublic(v1,rho1);
    var e2, h2, t2 := N.EncodePublic(v2,rho2);
    assert t1 == t2;
  }

  method CheckAssembleKey(retained1: array<bv8>, secret1: array<array<T.I>>, a1: array<array<T.I>>, v1: array<array<T.I>>,
                          rho1: array<bv8>, encoded1: array<bv8>, hash1: array<bv8>,
                          retained2: array<bv8>, secret2: array<array<T.I>>, a2: array<array<T.I>>, v2: array<array<T.I>>,
                          rho2: array<bv8>, encoded2: array<bv8>, hash2: array<bv8>)
    requires retained1.Length == 64 && N.Vec(secret1,3) && N.Vec(a1,9) && N.Vec(v1,3)
    requires N.Distinct(secret1) && N.Distinct(a1) && N.Distinct(v1)
    requires N.PolyObjects(secret1) !! N.PolyObjects(a1) && N.PolyObjects(secret1) !! N.PolyObjects(v1) && N.PolyObjects(a1) !! N.PolyObjects(v1)
    requires S.ValidPublic(S.PublicKey(N.Polys(a1),N.Polys(v1),rho1[..],encoded1[..],hash1[..]))
    requires rho1 != encoded1 && rho1 != hash1 && encoded1 != hash1
    requires retained2.Length == 64 && N.Vec(secret2,3) && N.Vec(a2,9) && N.Vec(v2,3)
    requires N.Distinct(secret2) && N.Distinct(a2) && N.Distinct(v2)
    requires N.PolyObjects(secret2) !! N.PolyObjects(a2) && N.PolyObjects(secret2) !! N.PolyObjects(v2) && N.PolyObjects(a2) !! N.PolyObjects(v2)
    requires S.ValidPublic(S.PublicKey(N.Polys(a2),N.Polys(v2),rho2[..],encoded2[..],hash2[..]))
    requires rho2 != encoded2 && rho2 != hash2 && encoded2 != hash2
  {
    var dk1, t1 := N.AssembleKey(retained1,secret1,a1,v1,rho1,encoded1,hash1);
    var dk2, t2 := N.AssembleKey(retained2,secret2,a2,v2,rho2,encoded2,hash2);
    assert t1 == t2;
  }

  method CheckBuildKey(seed1: array<bv8>, a1: array<array<T.I>>, rho1: array<bv8>, sigma1: array<bv8>,
                       seed2: array<bv8>, a2: array<array<T.I>>, rho2: array<bv8>, sigma2: array<bv8>)
    requires seed1.Length == 64 && rho1.Length == 32 && sigma1.Length == 32 && rho1 != sigma1
    requires N.Vec(a1,9) && N.Distinct(a1) && S.MatrixReady(rho1[..]) && N.Polys(a1) == S.Matrix(rho1[..])
    requires seed2.Length == 64 && rho2.Length == 32 && sigma2.Length == 32 && rho2 != sigma2
    requires N.Vec(a2,9) && N.Distinct(a2) && S.MatrixReady(rho2[..]) && N.Polys(a2) == S.Matrix(rho2[..])
  {
    var dk1, o1, t1 := N.BuildKey(seed1,a1,rho1,sigma1);
    var dk2, o2, t2 := N.BuildKey(seed2,a2,rho2,sigma2);
    assert t1 == t2;
  }

  // Released: the length and the matrix schedules of rho = G(d||3)[..32] (unpublished on RejectionLimit).
  method CheckKeyGen(seed1: array<bv8>, seed2: array<bv8>)
    requires seed1.Length == seed2.Length
    requires N.KeyGenRelease(seed1[..]) == N.KeyGenRelease(seed2[..]) && N.KeyGenPatterns(seed1[..]) == N.KeyGenPatterns(seed2[..])
  {
    var r1, t1 := N.KeyGen(seed1);
    var r2, t2 := N.KeyGen(seed2);
    assert t1 == t2;
  }

  // ---------- public-key parsing and encapsulation ----------

  // Released: the first invalid coefficient of the public part i.
  method CheckDecodeKeyPart(b1: array<bv8>, b2: array<bv8>, i: T.I)
    requires b1.Length == 1184 && b2.Length == 1184 && 0 <= i < 3
    requires N.KeyPartRelease(b1[..],i as int) == N.KeyPartRelease(b2[..],i as int)
  {
    var f1, t1 := N.DecodeKeyPart(b1,i);
    var f2, t2 := N.DecodeKeyPart(b2,i);
    assert t1 == t2;
  }

  method CheckParseWords(b1: array<bv8>, b2: array<bv8>)
    requires b1.Length == 1184 && b2.Length == 1184
    requires N.KeyRelease(b1[..]) == N.KeyRelease(b2[..])
  {
    var r1, t1 := N.ParseWords(b1);
    var r2, t2 := N.ParseWords(b2);
    assert t1 == t2;
  }

  method CheckParse(b1: array<bv8>, b2: array<bv8>)
    requires b1.Length == b2.Length
    requires N.KeyRelease(b1[..]) == N.KeyRelease(b2[..])
    requires N.ParseMatrixRelease(b1[..]) == N.ParseMatrixRelease(b2[..]) && N.ParseMatrixPatterns(b1[..]) == N.ParseMatrixPatterns(b2[..])
  {
    var r1, t1 := N.Parse(b1);
    var r2, t2 := N.Parse(b2);
    assert t1 == t2;
  }

  method CheckEncryptU(a1: array<array<T.I>>, y1: array<array<T.I>>, coins1: array<bv8>,
                       a2: array<array<T.I>>, y2: array<array<T.I>>, coins2: array<bv8>)
    requires N.Vec(a1,9) && N.Vec(y1,3) && coins1.Length == 32 && N.Polys(y1) == S.NoiseVector(coins1[..],0,true)
    requires N.Vec(a2,9) && N.Vec(y2,3) && coins2.Length == 32 && N.Polys(y2) == S.NoiseVector(coins2[..],0,true)
  {
    var c1, t1 := N.EncryptU(a1,y1,coins1);
    var c2, t2 := N.EncryptU(a2,y2,coins2);
    assert t1 == t2;
  }

  method CheckEncryptV(v1: array<array<T.I>>, y1: array<array<T.I>>, m1: array<bv8>, coins1: array<bv8>,
                       v2: array<array<T.I>>, y2: array<array<T.I>>, m2: array<bv8>, coins2: array<bv8>)
    requires N.Vec(v1,3) && N.Vec(y1,3) && m1.Length == 32 && coins1.Length == 32 && N.Polys(y1) == S.NoiseVector(coins1[..],0,true)
    requires N.Vec(v2,3) && N.Vec(y2,3) && m2.Length == 32 && coins2.Length == 32 && N.Polys(y2) == S.NoiseVector(coins2[..],0,true)
  {
    var c1, t1 := N.EncryptV(v1,y1,m1,coins1);
    var c2, t2 := N.EncryptV(v2,y2,m2,coins2);
    assert t1 == t2;
  }

  method CheckEncrypt(ek1: N.PublicKey, m1: array<bv8>, coins1: array<bv8>,
                      ek2: N.PublicKey, m2: array<bv8>, coins2: array<bv8>)
    requires ek1.Valid() && m1.Length == 32 && coins1.Length == 32
    requires ek2.Valid() && m2.Length == 32 && coins2.Length == 32
  {
    var c1, t1 := N.Encrypt(ek1,m1,coins1);
    var c2, t2 := N.Encrypt(ek2,m2,coins2);
    assert t1 == t2;
  }

  // Released: the public key's parse schedule; the message is independent.
  method CheckEncaps(b1: array<bv8>, m1: array<bv8>, b2: array<bv8>, m2: array<bv8>)
    requires b1.Length == b2.Length && m1.Length == m2.Length
    requires N.KeyRelease(b1[..]) == N.KeyRelease(b2[..])
    requires N.ParseMatrixRelease(b1[..]) == N.ParseMatrixRelease(b2[..]) && N.ParseMatrixPatterns(b1[..]) == N.ParseMatrixPatterns(b2[..])
  {
    var r1, t1 := N.Encaps(b1,m1);
    var r2, t2 := N.Encaps(b2,m2);
    assert t1 == t2;
  }

  // ---------- decryption and decapsulation ----------

  method CheckCipherPart(c1: array<bv8>, c2: array<bv8>, i: T.I)
    requires c1.Length == 1088 && c2.Length == 1088 && 0 <= i < 3
  {
    var r1, t1 := N.CipherPart(c1,i);
    var r2, t2 := N.CipherPart(c2,i);
    assert t1 == t2;
  }

  method CheckDecodeCipherU(c1: array<bv8>, c2: array<bv8>)
    requires c1.Length == 1088 && c2.Length == 1088
  {
    var u1, t1 := N.DecodeCipherU(c1);
    var u2, t2 := N.DecodeCipherU(c2);
    assert t1 == t2;
  }

  method CheckDecryptMask(s1: array<array<T.I>>, c1: array<bv8>, s2: array<array<T.I>>, c2: array<bv8>)
    requires N.Vec(s1,3) && c1.Length == 1088 && N.Vec(s2,3) && c2.Length == 1088
  {
    var m1, t1 := N.DecryptMask(s1,c1);
    var m2, t2 := N.DecryptMask(s2,c2);
    assert t1 == t2;
  }

  method CheckDecrypt(s1: array<array<T.I>>, c1: array<bv8>, s2: array<array<T.I>>, c2: array<bv8>)
    requires N.Vec(s1,3) && c1.Length == 1088 && N.Vec(s2,3) && c2.Length == 1088
  {
    var m1, t1 := N.Decrypt(s1,c1);
    var m2, t2 := N.Decrypt(s2,c2);
    assert t1 == t2;
  }

  method CheckWipeBytePreservingKey(a1: array<bv8>, dk1: N.SecretKey, a2: array<bv8>, dk2: N.SecretKey)
    requires T.JavaLength(a1.Length) && dk1.Valid() && a1 !in dk1.Repr() && a1 !in dk2.Repr()
    requires T.JavaLength(a2.Length) && dk2.Valid() && a2 !in dk2.Repr() && a1.Length == a2.Length && a1 != a2
    modifies a1, a2
  {
    var t1 := N.WipeBytePreservingKey(a1,dk1);
    var t2 := N.WipeBytePreservingKey(a2,dk2);
    assert t1 == t2;
  }

  method CheckWipeDecapsBuffers(m1: array<bv8>, i1: array<bv8>, g1: array<bv8>, z1: array<bv8>, r1: array<bv8>,
                                f1: array<bv8>, c1: array<bv8>, e1: array<bv8>, k1: array<bv8>, dk1: N.SecretKey,
                                m2: array<bv8>, i2: array<bv8>, g2: array<bv8>, z2: array<bv8>, r2: array<bv8>,
                                f2: array<bv8>, c2: array<bv8>, e2: array<bv8>, k2: array<bv8>, dk2: N.SecretKey)
    requires T.JavaLength(m1.Length) && T.JavaLength(i1.Length) && T.JavaLength(g1.Length)
    requires T.JavaLength(z1.Length) && T.JavaLength(r1.Length) && T.JavaLength(f1.Length)
    requires T.JavaLength(c1.Length) && T.JavaLength(e1.Length) && T.JavaLength(k1.Length)
    requires m1.Length == m2.Length && i1.Length == i2.Length && g1.Length == g2.Length
    requires z1.Length == z2.Length && r1.Length == r2.Length && f1.Length == f2.Length
    requires c1.Length == c2.Length && e1.Length == e2.Length && k1.Length == k2.Length
    requires dk1.Valid() && {m1,i1,g1,z1,r1,f1,c1,e1,k1} !! dk1.Repr() && {m1,i1,g1,z1,r1,f1,c1,e1,k1} !! dk2.Repr()
    requires dk2.Valid() && {m2,i2,g2,z2,r2,f2,c2,e2,k2} !! dk2.Repr()
    modifies m1, i1, g1, z1, r1, f1, c1, e1, k1, m2, i2, g2, z2, r2, f2, c2, e2, k2
  {
    var t1 := N.WipeDecapsBuffers(m1,i1,g1,z1,r1,f1,c1,e1,k1,dk1);
    var t2 := N.WipeDecapsBuffers(m2,i2,g2,z2,r2,f2,c2,e2,k2,dk2);
    assert t1 == t2;
  }

  // #117 V7: independent decapsulation keys and ciphertexts of equal length.
  // Nothing relates either ciphertext to its re-encryption, so the pair
  // includes one run selecting K and the other K-bar.
  method CheckDecaps(dk1: N.SecretKey, c1: array<bv8>, dk2: N.SecretKey, c2: array<bv8>)
    requires dk1.Valid() && dk2.Valid() && c1.Length == c2.Length
  {
    // Only the trace equations are needed; hiding the KEM model keeps the
    // solver from unfolding it while refuting a mutated trace.
    hide S.Decaps, S.Decrypt, S.Encrypt, N.ModelBytes;
    var k1, t1 := N.Decaps(dk1,c1);
    var k2, t2 := N.Decaps(dk2,c2);
    assert t1 == t2;
  }

  // The accepting/rejecting pairing stated explicitly on the spec-level match bit.
  method CheckDecapsMatchMismatch(dk1: N.SecretKey, c1: array<bv8>, dk2: N.SecretKey, c2: array<bv8>)
    requires dk1.Valid() && dk2.Valid() && c1.Length == 1088 && c2.Length == 1088
    requires Matches(dk1.Model(),c1[..]) && !Matches(dk2.Model(),c2[..])
  {
    var k1, t1 := N.Decaps(dk1,c1);
    var k2, t2 := N.Decaps(dk2,c2);
    assert t1 == t2;
  }

  method CheckDecapsAndDestroy(dk1: N.SecretKey, c1: array<bv8>, dk2: N.SecretKey, c2: array<bv8>)
    requires dk1.Valid() && c1.Length == 1088 && c1 !in dk1.Repr() && c2 !in dk1.Repr()
    requires dk2.Valid() && c2.Length == 1088 && c2 !in dk2.Repr() && dk1.Repr() !! dk2.Repr()
    modifies dk1.Repr(), dk2.Repr()
  {
    // As in CheckDecaps: only the trace equations are needed.
    hide S.Decaps, S.Decrypt, S.Encrypt, N.ModelBytes;
    var k1, t1 := N.DecapsAndDestroy(dk1,c1);
    var k2, t2 := N.DecapsAndDestroy(dk2,c2);
    assert t1 == t2;
  }

  // Released: the seed length and the matrix schedules of rho = G(d||3)[..32] (unpublished on RejectionLimit).
  method CheckDecapsFromSeed(seed1: array<bv8>, c1: array<bv8>, seed2: array<bv8>, c2: array<bv8>)
    requires seed1.Length == seed2.Length && c1.Length == c2.Length
    requires N.KeyGenRelease(seed1[..]) == N.KeyGenRelease(seed2[..]) && N.KeyGenPatterns(seed1[..]) == N.KeyGenPatterns(seed2[..])
  {
    var k1, t1 := N.DecapsFromSeed(seed1,c1);
    var k2, t2 := N.DecapsFromSeed(seed2,c2);
    assert t1 == t2;
  }

  method CheckSerializeSecret(dk1: N.SecretKey, dk2: N.SecretKey)
    requires dk1.Valid() && dk2.Valid()
  {
    var r1, t1 := N.SerializeSecret(dk1);
    var r2, t2 := N.SerializeSecret(dk2);
    assert t1 == t2;
  }

  // ---------- key lifecycle ----------

  method CheckPublicKeyDestroy(ek1: N.PublicKey, ek2: N.PublicKey)
    requires ek1.Valid() && ek2.Valid() && ek1.Repr() !! ek2.Repr()
    modifies ek1.Repr(), ek2.Repr()
  {
    var t1 := ek1.Destroy();
    var t2 := ek2.Destroy();
    assert t1 == t2;
  }

  method CheckSecretKeyDestroy(dk1: N.SecretKey, dk2: N.SecretKey)
    requires dk1.Valid() && dk2.Valid() && dk1.Repr() !! dk2.Repr()
    modifies dk1.Repr(), dk2.Repr()
  {
    var t1 := dk1.Destroy();
    var t2 := dk2.Destroy();
    assert t1 == t2;
  }
}
