.PHONY: web build

web:
	cd web && npm ci && npm run build

build: web
	go build -tags coraza.disabled_operators.validateSchema -o andey-proxy .
