const crypto = require('crypto');
const path = require('path');
const base64url = require('base64url');
const formatEcdsa = require('ecdsa-sig-formatter');
const spawn = require('child_process').spawn;
const Buffer = require('safe-buffer').Buffer;
const semver = require('semver');
const fs = require('fs');
const test = require('tap').test;
const jwa = require('..');

const nodeVersion = semver.clean(process.version);
const SUPPORTS_KEY_OBJECTS = typeof crypto.createPublicKey === 'function';

// these key files will be generated as part of `make test`
const rsaPrivateKey = fs.readFileSync(__dirname + '/rsa-private.pem').toString();
const rsaPublicKey = fs.readFileSync(__dirname + '/rsa-public.pem').toString();
const rsaPrivateKeyWithPassphrase = fs.readFileSync(__dirname + '/rsa-passphrase-private.pem').toString();
const rsaPublicKeyWithPassphrase = fs.readFileSync(__dirname + '/rsa-passphrase-public.pem').toString();
const rsaWrongPublicKey = fs.readFileSync(__dirname + '/rsa-wrong-public.pem').toString();
const ecdsaPrivateKey = {
  '256': fs.readFileSync(__dirname + '/ec256-private.pem').toString(),
  '384': fs.readFileSync(__dirname + '/ec384-private.pem').toString(),
  '512': fs.readFileSync(__dirname + '/ec512-private.pem').toString(),
};
const ecdsaPublicKey = {
  '256': fs.readFileSync(__dirname + '/ec256-public.pem').toString(),
  '384': fs.readFileSync(__dirname + '/ec384-public.pem').toString(),
  '512': fs.readFileSync(__dirname + '/ec512-public.pem').toString(),
};
const ecdsaWrongPublicKey = {
  '256': fs.readFileSync(__dirname + '/ec256-wrong-public.pem').toString(),
  '384': fs.readFileSync(__dirname + '/ec384-wrong-public.pem').toString(),
  '512': fs.readFileSync(__dirname + '/ec512-wrong-public.pem').toString(),
};

const BIT_DEPTHS = ['256', '384', '512'];

test('HMAC signing, verifying', function (t) {
  const input = 'eugene mirman';
  const secret = 'shhhhhhhhhh';
  BIT_DEPTHS.forEach(function (bits) {
    const algo = jwa('HS'+bits);
    const sig = algo.sign(input, secret);
    t.ok(algo.verify(input, sig, secret), 'should verify');
    t.notOk(algo.verify(input, 'other sig', secret), 'should verify');
    t.notOk(algo.verify(input, sig, 'incrorect'), 'shoud not verify');
  });
  t.end();
});

if (SUPPORTS_KEY_OBJECTS) {
  BIT_DEPTHS.forEach(function (bits) {
    const input = 'foo bar baz';
    const secret = 'this-is-a-bad-secret';
    const secretBuf = Buffer.from(secret, 'utf8');
    const secretObj = crypto.createSecretKey(secretBuf);

    test('HS' + bits + 'signing, verifying (w/ KeyObject)', function (t) {
      const algo = jwa('HS' + bits);

      const sigs = [
        algo.sign(input, secret),
        algo.sign(input, secretBuf),
        algo.sign(input, secretObj)
      ];

      for (var i = 0; i < sigs.length; ++i) {
        t.ok(algo.verify(input, sigs[i], secret));
        t.ok(algo.verify(input, sigs[i], secretBuf));
        t.ok(algo.verify(input, sigs[i], secretObj));
      }

      t.end();
    });
  });
}

test('RSA signing, verifying', function (t) {
  const input = 'h. jon benjamin';
  BIT_DEPTHS.forEach(function (bits) {
    const algo = jwa('RS'+bits);
    const sig = algo.sign(input, rsaPrivateKey);
    t.ok(algo.verify(input, sig, rsaPublicKey), 'should verify');
    t.notOk(algo.verify(input, sig, rsaWrongPublicKey), 'shoud not verify');
  });
  t.end();
});

// run only on nodejs version >= 0.11.8
if (semver.gte(nodeVersion, '0.11.8')) {
  test('RSA with passphrase signing, verifying', function (t) {
  const input = 'test input';
  BIT_DEPTHS.forEach(function (bits) {
    const algo = jwa('RS'+bits);
    const secret = 'test_pass';
    const sig = algo.sign(input, {key: rsaPrivateKeyWithPassphrase, passphrase: secret});
    t.ok(algo.verify(input, sig, rsaPublicKeyWithPassphrase), 'should verify');
  });
  t.end();
  });
}

if (SUPPORTS_KEY_OBJECTS) {
  BIT_DEPTHS.forEach(function (bits) {
    test('RS'+bits+': signing, verifying (KeyObject)', function (t) {
      const input = 'h. jon benjamin';
      const algo = jwa('RS'+bits);
      const sig = algo.sign(input, crypto.createPrivateKey(rsaPrivateKey));
      t.ok(algo.verify(input, sig, crypto.createPublicKey(rsaPublicKey)), 'should verify');
      t.notOk(algo.verify(input, sig, crypto.createPublicKey(rsaWrongPublicKey)), 'shoud not verify');
      t.end();
    });
  });
}


if (semver.satisfies(nodeVersion, '^6.12.0 || >=8.0.0')) {
  test('RSA-PSS signing, verifying', function (t) {
    const input = 'h. jon benjamin';
    BIT_DEPTHS.forEach(function (bits) {
      const algo = jwa('PS'+bits);
      const sig = algo.sign(input, rsaPrivateKey);
      t.ok(algo.verify(input, sig, rsaPublicKey), 'should verify');
      t.notOk(algo.verify(input, sig, rsaWrongPublicKey), 'shoud not verify');
    });
    t.end();
  });

  test('RSA-PSS with passphrase signing, verifying', function (t) {
    const input = 'test input';
    BIT_DEPTHS.forEach(function (bits) {
      const algo = jwa('PS'+bits);
      const sig = algo.sign(input, {key: rsaPrivateKeyWithPassphrase, passphrase: 'test_pass'});
      t.ok(algo.verify(input, sig, rsaPublicKeyWithPassphrase), 'should verify');
    });
    t.end();
  });

  if (SUPPORTS_KEY_OBJECTS) {
    BIT_DEPTHS.forEach(function (bits) {
      test('PS'+bits+': signing, verifying (KeyObject)', function (t) {
        const input = 'h. jon benjamin';
        const algo = jwa('PS'+bits);
        const sig = algo.sign(input, crypto.createPrivateKey(rsaPrivateKey));
        t.ok(algo.verify(input, sig, crypto.createPublicKey(rsaPublicKey)), 'should verify');
        t.notOk(algo.verify(input, sig, crypto.createPublicKey(rsaWrongPublicKey)), 'should not verify');
        t.end();
      });
    });
  }

  if (crypto.webcrypto && typeof crypto.KeyObject.prototype.toCryptoKey === 'function') {
    BIT_DEPTHS.forEach(function (bits) {
      test('PS'+bits+': signing, verifying (CryptoKey)', function (t) {
        const input = 'h. jon benjamin';
        const algo = jwa('PS'+bits);
        const privateKey = crypto.createPrivateKey(rsaPrivateKey)
          .toCryptoKey({ name: 'RSA-PSS', hash: 'SHA-' + bits }, false, ['sign']);
        const sig = algo.sign(input, privateKey);
        t.ok(algo.verify(input, sig, crypto.createPublicKey(rsaPublicKey)), 'should verify');
        t.end();
      });
    });
  }
}


BIT_DEPTHS.forEach(function (bits) {
  test('RS'+bits+': openssl sign -> js verify', function (t) {
    const input = 'iodine';
    const algo = jwa('RS'+bits);
    const dgst = spawn('openssl', ['dgst', '-sha'+bits, '-sign', __dirname + '/rsa-private.pem']);
    var buffer = Buffer.alloc(0);

    dgst.stdout.on('data', function (buf) {
      buffer = Buffer.concat([buffer, buf]);
    });

    dgst.stdin.write(input, function() {
      dgst.stdin.end();
    });

    dgst.on('exit', function (code) {
      if (code !== 0)
        return t.fail('could not test interop: openssl failure');
      const sig = base64url(buffer);

      t.ok(algo.verify(input, sig, rsaPublicKey), 'should verify');
      t.notOk(algo.verify(input, sig, rsaWrongPublicKey), 'should not verify');
      t.end();
    });
  });
});

if (semver.satisfies(nodeVersion, '^6.12.0 || >=8.0.0')) {
  BIT_DEPTHS.forEach(function (bits) {
    test('PS'+bits+': openssl sign -> js verify', function (t) {
      const input = 'iodine';
      const algo = jwa('PS'+bits);
      const dgst = spawn('openssl', ['dgst', '-sha'+bits, '-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:-1', '-sign', __dirname + '/rsa-private.pem']);
      var buffer = Buffer.alloc(0);

      dgst.stdout.on('data', function (buf) {
        buffer = Buffer.concat([buffer, buf]);
      });

      dgst.stdin.write(input, function() {
        dgst.stdin.end();
      });

      dgst.on('exit', function (code) {
        if (code !== 0)
          return t.fail('could not test interop: openssl failure');
        const sig = base64url(buffer);

        t.ok(algo.verify(input, sig, rsaPublicKey), 'should verify');
        t.notOk(algo.verify(input, sig, rsaWrongPublicKey), 'should not verify');
        t.end();
      });
    });
  });
}

BIT_DEPTHS.forEach(function (bits) {
  test('ES'+bits+': signing, verifying', function (t) {
    const input = 'kristen schaal';
    const algo = jwa('ES'+bits);
    const sig = algo.sign(input, ecdsaPrivateKey[bits]);
    t.ok(algo.verify(input, sig, ecdsaPublicKey[bits]), 'should verify');
    t.notOk(algo.verify(input, sig, ecdsaWrongPublicKey[bits]), 'should not verify');
    t.end();
  });
});

if (SUPPORTS_KEY_OBJECTS) {
  BIT_DEPTHS.forEach(function (bits) {
    test('ES'+bits+': signing, verifying (KeyObject)', function (t) {
      const input = 'kristen schaal';
      const algo = jwa('ES'+bits);
      const sig = algo.sign(input, crypto.createPrivateKey(ecdsaPrivateKey[bits]));
      t.ok(algo.verify(input, sig, crypto.createPublicKey(ecdsaPublicKey[bits])), 'should verify');
      t.notOk(algo.verify(input, sig, crypto.createPublicKey(ecdsaWrongPublicKey[bits])), 'should not verify');
      t.end();
    });
  });
}

BIT_DEPTHS.forEach(function (bits) {
  test('ES'+bits+': openssl sign -> js verify', function (t) {
    const input = 'strawberry';
    const algo = jwa('ES'+bits);
    const dgst = spawn('openssl', ['dgst', '-sha'+bits, '-sign', __dirname + '/ec'+bits+'-private.pem']);
    var buffer = Buffer.alloc(0);
    dgst.stdin.end(input);
    dgst.stdout.on('data', function (buf) {
      buffer = Buffer.concat([buffer, buf]);
    });
    dgst.on('exit', function (code) {
      if (code !== 0)
        return t.fail('could not test interop: openssl failure');
      const sig = formatEcdsa.derToJose(buffer, 'ES' + bits);
      t.ok(algo.verify(input, sig, ecdsaPublicKey[bits]), 'should verify');
      t.notOk(algo.verify(input, sig, ecdsaWrongPublicKey[bits]), 'should not verify');
      t.end();
    });
  });
});

BIT_DEPTHS.forEach(function (bits) {
  const input = 'bob\'s';
  const inputFile = path.join(__dirname, 'interop.input.txt');
  const signatureFile = path.join(__dirname, 'interop.sig.txt');

  function opensslVerify(keyfile) {
    return spawn('openssl', [
      'dgst',
      '-sha'+bits,
      '-verify', keyfile,
      '-signature', signatureFile,
      inputFile
    ]);
  }

  test('ES'+bits+': js sign -> openssl verify', function (t) {
    const publicKeyFile = path.join(__dirname, 'ec'+bits+'-public.pem');
    const wrongPublicKeyFile = path.join(__dirname, 'ec'+bits+'-wrong-public.pem');
    const privateKey = ecdsaPrivateKey[bits];
    const signature =
      formatEcdsa.joseToDer(
        jwa('ES'+bits).sign(input, privateKey),
        'ES' + bits
      );
    fs.writeFileSync(inputFile, input);
    fs.writeFileSync(signatureFile, signature);

    t.plan(2);
    opensslVerify(publicKeyFile).on('exit', function (code) {
      t.same(code, 0, 'should be a successful exit');
    });
    opensslVerify(wrongPublicKeyFile).on('exit', function (code) {
      t.same(code, 1, 'should be invalid');
    });
  });
});

BIT_DEPTHS.forEach(function (bits) {
  const input = 'burgers';
  const inputFile = path.join(__dirname, 'interop.input.txt');
  const signatureFile = path.join(__dirname, 'interop.sig.txt');

  function opensslVerify(keyfile) {
    return spawn('openssl', [
      'dgst',
      '-sha'+bits,
      '-verify', keyfile,
      '-signature', signatureFile,
      inputFile
    ]);
  }

  test('RS'+bits+': js sign -> openssl verify', function (t) {
    const publicKeyFile = path.join(__dirname, 'rsa-public.pem');
    const wrongPublicKeyFile = path.join(__dirname, 'rsa-wrong-public.pem');
    const privateKey = rsaPrivateKey;
    const signature =
      base64url.toBuffer(
        jwa('RS'+bits).sign(input, privateKey)
      );
    fs.writeFileSync(signatureFile, signature);
    fs.writeFileSync(inputFile, input);

    t.plan(2);
    opensslVerify(publicKeyFile).on('exit', function (code) {
      t.same(code, 0, 'should be a successful exit');
    });
    opensslVerify(wrongPublicKeyFile).on('exit', function (code) {
      t.same(code, 1, 'should be invalid');
    });
  });
});

if (semver.satisfies(nodeVersion, '^6.12.0 || >=8.0.0')) {
  BIT_DEPTHS.forEach(function (bits) {
    const input = 'burgers';
    const inputFile = path.join(__dirname, 'interop.input.txt');
    const signatureFile = path.join(__dirname, 'interop.sig.txt');

    function opensslVerify(keyfile) {
      return spawn('openssl', [
        'dgst',
        '-sha'+bits,
        '-sigopt', 'rsa_padding_mode:pss',
        '-verify', keyfile,
        '-signature', signatureFile,
        inputFile
      ]);
    }

    test('PS'+bits+': js sign -> openssl verify', function (t) {
      const publicKeyFile = path.join(__dirname, 'rsa-public.pem');
      const wrongPublicKeyFile = path.join(__dirname, 'rsa-wrong-public.pem');
      const privateKey = rsaPrivateKey;
      const signature =
        base64url.toBuffer(
          jwa('PS'+bits).sign(input, privateKey)
        );
      fs.writeFileSync(signatureFile, signature);
      fs.writeFileSync(inputFile, input);

      t.plan(2);
      opensslVerify(publicKeyFile).on('exit', function (code) {
        t.same(code, 0, 'should be a successful exit');
      });
      opensslVerify(wrongPublicKeyFile).on('exit', function (code) {
        t.same(code, 1, 'should be invalid');
      });
    });
  });
}


test('jwa: none', function (t) {
  const input = 'whatever';
  const algo = jwa('none');
  const sig = algo.sign(input);
  t.ok(algo.verify(input, sig), 'should verify');
  t.notOk(algo.verify(input, 'something'), 'shoud not verify');
  t.end();
});

test('jwa: some garbage algorithm', function (t) {
  try {
    jwa('something bogus');
    t.fail('should throw');
  } catch(ex) {
    t.same(ex.name, 'TypeError');
    t.ok(ex.message.match(/valid algorithm/), 'should say something about algorithms');
  }
  t.end();
});

['hs256', 'nonE', 'ps256', 'es256', 'rs256'].forEach(function (alg) {
  test('jwa: non-IANA names', function (t) {
    try {
      jwa(alg);
      t.fail('should throw');
    } catch(ex) {
      t.same(ex.name, 'TypeError');
      t.ok(ex.message.match(/valid algorithm/), 'should say something about algorithms');
    }
    t.end();
  });
});

['ahs256b', 'anoneb', 'none256', 'rsnone'].forEach(function (superstringAlg) {
  test('jwa: superstrings of other algorithms', function (t) {
    try {
      jwa(superstringAlg);
      t.fail('should throw');
    } catch(ex) {
      t.same(ex.name, 'TypeError');
      t.ok(ex.message.match(/valid algorithm/), 'should say something about algorithms');
    }
    t.end();
  });
});

['rs', 'ps', 'es', 'hs'].forEach(function (partialAlg) {
  test('jwa: partial strings of other algorithms', function (t) {
    try {
      jwa(partialAlg);
      t.fail('should throw');
    } catch(ex) {
      t.same(ex.name, 'TypeError');
      t.ok(ex.message.match(/valid algorithm/), 'should say something about algorithms');
    }
    t.end();
  });
});

test('jwa: hs512, missing secret', function (t) {
  const algo = jwa('HS512');
  try {
    algo.sign('some stuff');
    t.fail('should throw');
  } catch(ex) {
    t.same(ex.name, 'TypeError');
    t.ok(ex.message.match(/secret/), 'should say something about secrets');
  }
  t.end();
});

test('jwa: hs512, weird input type', function (t) {
  const algo = jwa('HS512');
  const input = {a: ['whatever', 'this', 'is']};
  const secret = 'bones';
  const sig = algo.sign(input, secret);
  t.ok(algo.verify(input, sig, secret), 'should verify');
  t.notOk(algo.verify(input, sig, 'other thing'), 'should not verify');
  t.end();
});

test('jwa: rs512, weird input type', function (t) {
  const algo = jwa('RS512');
  const input = {a: ['whatever', 'this', 'is']};
  const sig = algo.sign(input, rsaPrivateKey);
  t.ok(algo.verify(input, sig, rsaPublicKey), 'should verify');
  t.notOk(algo.verify(input, sig, rsaWrongPublicKey), 'should not verify');
  t.end();
});

test('jwa: rs512, missing signing key', function (t) {
  const algo = jwa('RS512');
  try {
    algo.sign('some stuff');
    t.fail('should throw');
  } catch(ex) {
    t.same(ex.name, 'TypeError');
    t.ok(ex.message.match(/key/), 'should say something about keys');
  }
  t.end();
});

test('jwa: rs512, missing verifying key', function (t) {
  const algo = jwa('RS512');
  const input = {a: ['whatever', 'this', 'is']};
  const sig = algo.sign(input, rsaPrivateKey);
  try {
    algo.verify(input, sig);
    t.fail('should throw');
  } catch(ex) {
    t.same(ex.name, 'TypeError');
    t.ok(ex.message.match(/key/), 'should say something about keys');
  }
  t.end();
});

if (semver.satisfies(nodeVersion, '^6.12.0 || >=8.0.0')) {
  test('jwa: ps512, weird input type', function (t) {
    const algo = jwa('PS512');
    const input = {a: ['whatever', 'this', 'is']};
    const sig = algo.sign(input, rsaPrivateKey);
    t.ok(algo.verify(input, sig, rsaPublicKey), 'should verify');
    t.notOk(algo.verify(input, sig, rsaWrongPublicKey), 'should not verify');
    t.end();
  });

  test('jwa: ps512, missing signing key', function (t) {
    const algo = jwa('PS512');
    try {
      algo.sign('some stuff');
      t.fail('should throw');
    } catch(ex) {
      t.same(ex.name, 'TypeError');
      t.ok(ex.message.match(/key/), 'should say something about keys');
    }
    t.end();
  });

  test('jwa: ps512, missing verifying key', function (t) {
    const algo = jwa('PS512');
    const input = {a: ['whatever', 'this', 'is']};
    const sig = algo.sign(input, rsaPrivateKey);
    try {
      algo.verify(input, sig);
      t.fail('should throw');
    } catch(ex) {
      t.same(ex.name, 'TypeError');
      t.ok(ex.message.match(/key/), 'should say something about keys');
    }
    t.end();
  });
}

function call(fn) {
  const args = [].slice.call(arguments, 1);
  return new Promise(function (resolve, reject) {
    args.push(function (err, res) { err ? reject(err) : resolve(res); });
    fn.apply(null, args);
  });
}

test('callback signing, verifying', async function (t) {
  const input = 'eugene mirman';
  const cases = [];
  BIT_DEPTHS.forEach(function (bits) {
    cases.push(['HS' + bits, 'shhhhhhhhhh', 'shhhhhhhhhh', 'incorrect']);
    cases.push(['RS' + bits, rsaPrivateKey, rsaPublicKey, rsaWrongPublicKey]);
    cases.push(['PS' + bits, rsaPrivateKey, rsaPublicKey, rsaWrongPublicKey]);
    cases.push(['ES' + bits, ecdsaPrivateKey[bits], ecdsaPublicKey[bits], ecdsaWrongPublicKey[bits]]);
  });
  cases.push(['PS256', { key: rsaPrivateKeyWithPassphrase, passphrase: 'test_pass' }, rsaPublicKeyWithPassphrase, rsaWrongPublicKey]);

  for (const [name, priv, pub, wrong] of cases) {
    const algo = jwa(name);
    const sig = await call(algo.sign, input, priv);
    t.ok(await call(algo.verify, input, sig, pub), name + ' should verify');
    t.notOk(await call(algo.verify, input, sig, wrong), name + ' should not verify with wrong key');
    t.notOk(await call(algo.verify, 'other', sig, pub), name + ' should not verify other input');
    if (/^(HS|RS)/.test(name)) { // PSS and ECDSA signatures are randomized
      t.equal(sig, algo.sign(input, priv), name + ' matches sync sign');
    }
    t.ok(algo.verify(input, sig, pub), name + ' callback sig verifies sync');
    t.ok(await call(algo.verify, input, algo.sign(input, priv), pub), name + ' sync sig verifies via callback');
  }

  const none = jwa('none');
  t.equal(await call(none.sign, 'x'), '');
  t.ok(await call(none.verify, 'x', ''));

  try {
    await call(jwa('RS256').sign, input, 123);
    t.fail('should pass error to callback');
  } catch (e) {
    t.ok(e instanceof TypeError, 'invalid key goes to callback');
  }
  t.end();
});

function rejects(t, promise, msg) {
  return promise.then(function () { t.fail(msg); }, function () { t.pass(msg); });
}

test('ES callback verify/sign reject key and signature mismatches like sync', async function (t) {
  const rsaSig = jwa('RS256').sign('x', rsaPrivateKey);
  t.throws(() => jwa('ES256').verify('x', rsaSig, rsaPublicKey), 'sync throws');
  await rejects(t, call(jwa('ES256').verify, 'x', rsaSig, rsaPublicKey), 'RSA sig under ES256');
  await rejects(t, call(jwa('ES256').sign, 'x', rsaPrivateKey), 'RSA key under ES256');

  const sig384 = jwa('ES384').sign('x', ecdsaPrivateKey['384']);
  await rejects(t, call(jwa('ES256').verify, 'x', sig384, ecdsaPublicKey['384']), 'P-384 sig under ES256');
  await rejects(t, call(jwa('ES256').verify, 'x', '', ecdsaPublicKey['256']), 'empty ES256 sig');
  t.end();
});

if (SUPPORTS_KEY_OBJECTS) {
  test('callback signing, verifying (w/ KeyObject)', async function (t) {
    const algo = jwa('ES256');
    const sig = await call(algo.sign, 'x', crypto.createPrivateKey(ecdsaPrivateKey['256']));
    t.ok(await call(algo.verify, 'x', sig, crypto.createPublicKey(ecdsaPublicKey['256'])));
    t.end();
  });
}
