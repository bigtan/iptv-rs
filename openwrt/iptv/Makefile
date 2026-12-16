include $(TOPDIR)/rules.mk

PKG_NAME:=iptv
PKG_VERSION:=0.4.0
PKG_RELEASE:=1

ifneq ($(strip $(IPTV_LOCAL_BIN)),)
  PKG_SOURCE:=
  PKG_SOURCE_URL:=
  PKG_HASH:=skip
else
  PKG_SOURCE_URL:=https://github.com/bigtan/iptv-rs/releases/download/v$(PKG_VERSION)

  ifeq ($(ARCH),aarch64)
    PKG_SOURCE:=iptv-rs-aarch64-unknown-linux-musl.zip
    PKG_HASH:=0903f95ee9d0c5861e1717b7f6711d3accc0c765624a815307c3f9047643cb24
  else ifeq ($(ARCH),x86_64)
    PKG_SOURCE:=iptv-rs-x86_64-unknown-linux-musl.zip
    PKG_HASH:=674f79ea344a1beed9d6ad5e7d3e5208a5fda0c51a3d7c9605c9e1a210c437f4
  else
    PKG_SOURCE:=unsupported-$(ARCH).zip
    PKG_HASH:=skip
  endif

  UNPACK_CMD=unzip -q -d $(PKG_BUILD_DIR) $(DL_DIR)/$(PKG_SOURCE)
endif

PKG_LICENSE:=AGPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=iptv-rs maintainers

include $(INCLUDE_DIR)/package.mk

define Package/iptv
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Rust IPTV proxy with RTSP replay and multicast proxy support
  URL:=https://github.com/bigtan/iptv-rs
endef

define Package/iptv/description
  iptv-rs is an IPTV proxy with playlist/XMLTV generation, UDP multicast
  proxying, Telecom FCC bootstrap support, RTSP replay, and management
  endpoints.
endef

define Build/Compile
endef

ifneq ($(strip $(IPTV_LOCAL_BIN)),)
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(IPTV_LOCAL_BIN) $(PKG_BUILD_DIR)/iptv-rs
	$(if $(strip $(IPTV_LOCAL_LICENSE)),$(CP) $(IPTV_LOCAL_LICENSE) $(PKG_BUILD_DIR)/LICENSE)
endef
else ifeq ($(filter aarch64 x86_64,$(ARCH)),)
define Build/Prepare
	$(error Prebuilt iptv-rs release binaries are only available for aarch64 and x86_64 musl)
endef
endif

define Package/iptv/conffiles
/etc/config/iptv
endef

define Package/iptv/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/iptv-rs $(1)/usr/bin/iptv-rs
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/iptv.config $(1)/etc/config/iptv
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/iptv.init $(1)/etc/init.d/iptv
endef

$(eval $(call BuildPackage,iptv))
