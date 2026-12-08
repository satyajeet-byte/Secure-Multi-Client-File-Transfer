.PHONY: run-server run-client server-gui client-gui certificate test benchmark
run-server:
	python -m server.server
run-client:
	python -m client.client
server-gui:
	python -m server.gui
client-gui:
	python -m client.gui
certificate:
	python -m certificates.generate
test:
	python -m unittest discover -v
benchmark:
	python -m tests.benchmark
