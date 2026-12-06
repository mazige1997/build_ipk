include $(TOPDIR)/rules.mk

LUCI_TITLE:=GitHub Hosts 优选（本地测速 / 故障自愈）
LUCI_DESCRIPTION:=在本地实测 GitHub 相关域名的访问延迟，选出最快 IP 写入 /etc/hosts；支持定时更新，GitHub 不可达时自动重新优选。
# 核心为 C 程序（src/Makefile）；curl / ca-bundle 仅在需要 DoH、官方 meta 或
# HTTP 终审时作为外部命令调用，不做链接依赖。
LUCI_DEPENDS:=+curl +ca-bundle

# 包版本号（需在 include luci.mk 之前定义，否则 ipk 版本为默认的 0）
PKG_VERSION:=0.1.0

# 注意：存在 src/Makefile 时 luci.mk 会自动按目标架构打包，不要设置 LUCI_PKGARCH:=all

# 兼容两种常见放置位置：feeds/luci/applications/ 或 SDK 的 package/
LUCI_MK_FILE := $(firstword $(wildcard $(TOPDIR)/feeds/luci/luci.mk ../../luci.mk ../../../feeds/luci/luci.mk))
ifeq ($(LUCI_MK_FILE),)
  $(error 找不到 luci.mk：请把本目录放到 feeds/luci/applications/，或在 OpenWrt SDK 中确保 feeds/luci 已安装)
endif
include $(LUCI_MK_FILE)

# call BuildPackage - OpenWrt buildroot signature
