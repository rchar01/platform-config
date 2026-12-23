# Bastion Runtime

The [registered submodule](../.gitmodules) pins the runtime installed by
[`k8s_bastion_access`](../roles/k8s_bastion_access/README.md). From a fresh
checkout, initialize that pin from the root of `platform-config`:

```bash
git submodule update --init --recursive
git submodule status -- vendor/platform-k8s-bastion
```

The [role defaults](../roles/k8s_bastion_access/defaults/main.yml) select
`vendor/platform-k8s-bastion/runtime` via `k8s_bastion_runtime_src`. An alternate
checkout must be visible to the controller and satisfy the same version and
capability checks. The container does not automatically mount sibling sources.

`git submodule status` prefixes are useful diagnostics:

- `-` means the submodule is uninitialized in this checkout.
- `+` means the checked-out commit differs from the parent repository's index.
- `U` indicates a merge conflict. Stop and resolve the intended pin first.
- A leading space means the checked-out commit matches the index. Check for
  local edits separately before changing the pin.

## Change the Pin

For an intentional update only, substitute a reviewed release tag. Check the
runtime manifest, role defaults, tests and [operator contract](../docs/k8s-bastion.md)
together. Review the gitlink change before committing.

```bash
git -C vendor/platform-k8s-bastion fetch origin tag vX.Y.Z
git -C vendor/platform-k8s-bastion checkout vX.Y.Z
git add vendor/platform-k8s-bastion
```
