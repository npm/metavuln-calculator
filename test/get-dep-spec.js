const t = require('tap')
const getDepSpec = require('../lib/get-dep-spec.js')

t.equal(getDepSpec({
  dependencies: { dep: '1' },
}, 'dep'), '1')

t.equal(getDepSpec({
  optionalDependencies: { dep: '1' },
}, 'dep'), '1')

t.equal(getDepSpec({
  dependencies: null,
  optionalDependencies: { dep: '1' },
}, 'dep'), '1', 'allows dependencies to be null')

t.equal(getDepSpec({
  peerDependencies: { dep: '1' },
}, 'dep'), '1')

t.equal(getDepSpec({
  dependencies: null,
  optioanlDependencies: null,
  peerDependencies: { dep: '1' },
}, 'dep'), '1', 'allows optionalDependencies to be null')

t.equal(getDepSpec({
  dependencies: { dep: '1' },
  optionalDependencies: { dep: '2' },
}, 'dep'), '1', 'prefer prod deps over optional')

t.equal(getDepSpec({
  dependencies: { dep: '1' },
  peerDependencies: { dep: '2' },
}, 'dep'), '1', 'prefer prod deps over peer')

t.equal(getDepSpec({
  optionalDependencies: { dep: '1' },
  peerDependencies: { dep: '2' },
}, 'dep'), '1', 'prefer optional deps over peer')

t.equal(getDepSpec({
  devDependencies: { dep: '1' },
}, 'dep'), null, 'ignore dev')

t.test('exact match continues to work', t => {
  t.equal(getDepSpec({ dependencies: { semver: '7.3.5' } }, 'semver'), '7.3.5')
  t.equal(getDepSpec({ optionalDependencies: { semver: '^7' } }, 'semver'), '^7')
  t.equal(getDepSpec({ peerDependencies: { semver: '*' } }, 'semver'), '*')
  t.equal(getDepSpec({ dependencies: { other: '1' } }, 'semver'), null)
  t.end()
})

t.test('alias npm:<name>@<range>', t => {
  t.equal(
    getDepSpec({ dependencies: { npt_semver: 'npm:semver@7.3.5' } }, 'semver'),
    '7.3.5')
  t.equal(
    getDepSpec({ dependencies: { 'vscode-semver': 'npm:semver@=5.5.0' } }, 'semver'),
    '=5.5.0')
  t.equal(
    getDepSpec({ optionalDependencies: { a: 'npm:semver@^7.0.0' } }, 'semver'),
    '^7.0.0')
  t.end()
})

t.test('alias from another package does not match', t => {
  t.equal(
    getDepSpec({ dependencies: { a: 'npm:other@1.0.0' } }, 'semver'),
    null)
  t.end()
})

t.test('exact key takes precedence over alias', t => {
  t.equal(
    getDepSpec({ dependencies: { semver: '7.3.5', a: 'npm:semver@^6' } }, 'semver'),
    '7.3.5')
  t.end()
})

t.test('invalid spec do not launch', t => {
  t.equal(getDepSpec({ dependencies: { a: 'npm:@@@' } }, 'semver'), null)
  t.end()
})

t.test('null dependency fields do not break alias lookup', t => {
  t.equal(getDepSpec({
    dependencies: null,
    optionalDependencies: null,
    peerDependencies: null,
  }, 'semver'), null)
  t.equal(getDepSpec({
    dependencies: null,
    optionalDependencies: { a: 'npm:semver@^7.0.0' },
  }, 'semver'), '^7.0.0')
  t.end()
})
