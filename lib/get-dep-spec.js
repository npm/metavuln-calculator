const npa = require('npm-package-arg')

const aliasSpec = (deps, name) => {
  for (const [key, spec] of Object.entries(deps || {})) {
    if (typeof spec !== 'string' || !spec.startsWith('npm:')) {
      continue
    }
    try {
      const { subSpec } = npa.resolve(key, spec)
      if (subSpec.name === name) {
        return subSpec.rawSpec
      }
    } catch {
      // invalid spec, ignore it
    }
  }
  return null
}

module.exports = (mani, name) => {
  // skip dev because that only matters at the root,
  // where we aren't fetching a manifest from the registry
  // with multiple versions anyway.
  const {
    dependencies: deps = {},
    optionalDependencies: optDeps = {},
    peerDependencies: peerDeps = {},
  } = mani

  const exact = deps && typeof deps[name] === 'string' ? deps[name]
    : optDeps && typeof optDeps[name] === 'string' ? optDeps[name]
    : peerDeps && typeof peerDeps[name] === 'string' ? peerDeps[name]
    : null
  if (exact !== null) {
    return exact
  }

  return aliasSpec(deps, name) ?? aliasSpec(optDeps, name) ?? aliasSpec(peerDeps, name)
}
