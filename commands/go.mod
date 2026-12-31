module commands

go 1.27

require (
	TOML-to-JSON v0.0.0
	github.com/varuniyer/EROFS-verity-image v0.0.0
	golang.org/x/crypto v0.62.0
	signed-go-build v0.0.0
)

require golang.org/x/sys v0.51.0 // indirect

replace TOML-to-JSON => ../../TOML-to-JSON

replace github.com/varuniyer/EROFS-verity-image => ../../EROFS-verity-image

replace signed-go-build => ../../signed-go-build
