@echo off
chcp 936 >nul 2>nul
title 一键检测 - 只读取证
cd /d "%~dp0"
echo.
echo  代理/翻墙工具痕迹一键全检（只读取证，不改动任何设置）
echo  ----------------------------------------------------
echo  17 项：进程、WinINET/WinHTTP 代理、环境变量、网卡DNS、
echo         路由、虚拟网卡、hosts、已安装程序、自启动、服务、
echo         计划任务、Prefetch、快捷方式、安装目录、下载包、连通性
echo.
echo  普通权限能查大部分；管理员权限多查：
echo  Prefetch 历史、完整计划任务、隐藏网卡。
echo.
set /p ans=按 Y 回车 = 管理员权限运行（会弹 UAC），直接回车 = 普通权限:
if /i "%ans%"=="Y" (
  powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','%~dp0一键检测.ps1'"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0一键检测.ps1"
