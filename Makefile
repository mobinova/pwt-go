.PHONY: generate
generate:
	protoc 	-I .  \
			--go_out=./ \
			--go_opt=paths=source_relative \
		  	./pwt.proto