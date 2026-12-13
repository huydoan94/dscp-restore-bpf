# OpenWrt package: build with the repository linked as package/dscp-restore in
# an SDK or source tree with the BPF toolchain enabled.
include $(TOPDIR)/rules.mk

PKG_NAME:=dscp-restore
PKG_VERSION:=0.1.5
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/bpf.mk

define Package/dscp-restore
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Restore download DSCP from upload DSCP with tcx eBPF
  DEPENDS:=+libbpf $(BPF_DEPENDS)
endef

define Package/dscp-restore/description
  Gives download packets the DSCP their connection uses on upload, with two
  tcx eBPF programs and a flow map on each configured WAN device. Works with
  or without SQM: SQM's ingress redirect sees the restored DSCP.
endef

define Package/dscp-restore/conffiles
/etc/config/dscp-restore
endef

# Sources only: a development build leaves outputs in src/, and copying them
# would make the package ship that build instead of compiling its own.
define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/*.c ./src/*.h ./src/Makefile ./src/bpf-include $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) \
		CLANG="$(CLANG)" LLVM_STRIP="$(LLVM_STRIP)" BPF_TARGET="$(BPF_TARGET)" \
		UAPI_INCLUDE="$(TOOLCHAIN_DIR)/include" \
		CC="$(TARGET_CC)" CFLAGS="$(TARGET_CFLAGS)" \
		CPPFLAGS="$(TARGET_CPPFLAGS)" LDFLAGS="$(TARGET_LDFLAGS)"
endef

define Package/dscp-restore/install
	$(INSTALL_DIR) $(1)/lib/bpf $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config \
		$(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/dscp-restore.o $(1)/lib/bpf/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/dscp-restore $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/dscp-restore.init $(1)/etc/init.d/dscp-restore
	$(INSTALL_CONF) ./files/dscp-restore.config $(1)/etc/config/dscp-restore
	$(INSTALL_DATA) ./files/dscp-restore.hotplug $(1)/etc/hotplug.d/iface/50-dscp-restore
endef

$(eval $(call BuildPackage,dscp-restore))
