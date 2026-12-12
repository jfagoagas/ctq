# Rewrites govulncheck's OpenVEX output so grype can apply it to a syft SBOM.
# Used by openvex.sh; needs --arg author.
#
# govulncheck writes every statement as
#   products: [{"@id": "Unknown Product", subcomponents: [{"@id": <module purl>}]}]
# grype looks for a statement whose product is the purl of the package it
# matched, so the module purl has to be the product. Read each statement as
# "this module, as ctq uses it": the document is only valid for ctq.
#
# The purls are spelled differently from syft's in two ways:
#   - govulncheck escapes the slashes of the module path (golang.org%2Fx%2Fnet)
#   - govulncheck writes stdlib@v1.2.3, syft writes stdlib@1.2.3

def syft_purl:
  gsub("%2F"; "/")
  | sub("^pkg:golang/stdlib@v"; "pkg:golang/stdlib@");

.author = $author
# govulncheck omits the key when it has nothing to report.
| .statements = [
    (.statements // [])[]
    | .products = [.products[].subcomponents[] | {"@id": (.["@id"] | syft_purl)}]
  ]
