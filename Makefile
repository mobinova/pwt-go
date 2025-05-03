.PHONY: generate
generate:
	protoc 	-I .  \
			--go_out=./ \
			--go_opt=paths=source_relative \
		  	./pwt.proto

.PHONY: bench
bench:
	go test -bench=. -benchmem -memprofile memprofile.out -cpuprofile profile.out