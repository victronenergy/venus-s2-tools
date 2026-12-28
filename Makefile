FILES =									\
	s2-cem-cli.py						\
	s2-dbus-ws-bridge.py				\
	s2-sniffer.py						\
	s2-dbus-ws-bridge.py					\

# The Python packages in the submodules, without their tests
EXT =									\
	aiovelib/aiovelib					\
	resflex-open-s2-hems-connector/s2_cem_lib	\

all:

install:
	install -d $(DESTDIR)$(bindir)/ext
	install -m 0644 $(FILES) s2connect.py $(DESTDIR)$(bindir)
	cd ext && find $(EXT) -name '*.py' ! -path '*/tests/*' \
		-exec cp --parents -t $(DESTDIR)$(bindir)/ext {} +
	chmod +x $(addprefix $(DESTDIR)$(bindir)/,$(FILES))

testinstall:
	$(eval TMP := $(shell mktemp -d))
	$(MAKE) DESTDIR=$(TMP) install
	(cd $(TMP) && ./s2-cem-cli.py --help > /dev/null)
	(cd $(TMP) && ./s2-sniffer.py --help > /dev/null)
	(cd $(TMP) && ./s2-dbus-ws-bridge.py --help > /dev/null)
	test -f $(TMP)/ext/resflex-open-s2-hems-connector/s2_cem_lib/__init__.py
	-rm -rf $(TMP)

clean:

.PHONY: help install testinstall clean
