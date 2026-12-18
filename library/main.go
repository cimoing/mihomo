package main

import "net"

func init() {
	net.DefaultResolver.PreferGo = true
}

func main() {}
