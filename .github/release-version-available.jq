.crate.id == "libperm"
and (.versions | type == "array" and length > 0)
and all(.versions[]; (.num | type == "string"))
and ((.crate.versions | sort) == ([.versions[].id] | sort))
and (any(.versions[]; (.num | split("+")[0]) == $version) | not)
