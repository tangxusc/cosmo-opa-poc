package main

import (
	"github.com/example/cosmo-opa-poc/pkg/opaauth"
	routercmd "github.com/wundergraph/cosmo/router/cmd"
	"github.com/wundergraph/cosmo/router/core"
)

func init() {
	core.RegisterModule(&opaauth.Module{})
}

func main() {
	routercmd.Main()
}
