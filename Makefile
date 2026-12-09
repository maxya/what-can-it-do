# Bump the package version in one step:
#
#	make version 0.1.2          (leading "v" optional; V=0.1.2 / VERSION=0.1.2
#	                             also work)
#
# Updates package.json + package-lock.json (via `npm version --no-git-tag-version`,
# which also rejects invalid or unchanged versions), rewrites VERSION in
# src/version.ts from the canonical package.json value, then verifies all
# three agree. Does not commit or tag -- review with `git diff`, then `npm test`.

.PHONY: version

NEW_VERSION := $(strip $(or $(VERSION),$(V)))

# Positional form: `make version 0.1.2` -- the version arrives as the second
# goal. Adopt it (unless V=/VERSION= was given) and define it as a no-op
# target so make does not complain that there is no rule for it.
ifeq (version,$(firstword $(MAKECMDGOALS)))
  POSITIONAL := $(word 2,$(MAKECMDGOALS))
  ifneq ($(POSITIONAL),)
    ifeq ($(NEW_VERSION),)
      NEW_VERSION := $(POSITIONAL)
    endif
    $(eval $(POSITIONAL):;@true)
  endif
endif

version:
	@test -n "$(NEW_VERSION)" || { echo "usage: make version 0.1.2   (or: make version V=0.1.2)" >&2; exit 1; }
	npm version "$(NEW_VERSION)" --no-git-tag-version
	@node -e 'const fs=require("fs");const v=JSON.parse(fs.readFileSync("package.json","utf8")).version;const p="src/version.ts";const s=fs.readFileSync(p,"utf8");const n=s.replace(/export const VERSION = "[^"]*";/,"export const VERSION = \""+v+"\";");if(n===s){console.error("error: VERSION line not found in "+p);process.exit(1);}fs.writeFileSync(p,n);console.log("src/version.ts -> "+v);'
	@node -e 'const fs=require("fs");const pkg=JSON.parse(fs.readFileSync("package.json","utf8")).version;const lock=JSON.parse(fs.readFileSync("package-lock.json","utf8"));const lockv=lock.packages[""].version;const ts=fs.readFileSync("src/version.ts","utf8").match(/VERSION = "([^"]*)"/)[1];if(pkg!==lockv||pkg!==ts){console.error("error: version mismatch: package.json="+pkg+" package-lock.json="+lockv+" src/version.ts="+ts);process.exit(1);}console.log("version "+pkg+" consistent in package.json, package-lock.json, src/version.ts");'
	@echo "next: npm test && git diff"
