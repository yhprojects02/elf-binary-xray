.PHONY: run test build clean docker-build docker-run

run:
	cargo run --release

test:
	cargo test

build:
	cargo build --release

clean:
	cargo clean

docker-build:
	docker build -t elf-binary-xray:local .

docker-run:
	docker run --rm -p 8080:8080 elf-binary-xray:local
