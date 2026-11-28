## Ech-Workers Python版的客户端

基于原作者v1.4版本修改，支持开机启动自动启动代理，适配2k小屏，敏感数据脱敏，支持关闭/开启ECH(核心支持才可用)。

## 编译方法

### 方法一：PyInstaller

**特点：**

- ✅ 单个exe文件，分发方便
- ✅ 兼容性好，支持所有Python版本
- ❌ 文件较大
- ❌ 启动稍慢
- ✅ 支持开机启动

**编译步骤：**
```cmd
# 1. 创建虚拟环境
python -m venv env

# 2. 激活虚拟环境（Windows CMD）
env\Scripts\activate

# 3. 安装依赖
pip install -r requirements.txt
pip install pyinstaller

# 4. 编译
pyinstaller --onefile --windowed --name "ECHWorkers-Client" gui.py
# 或者 onedir 模式（exe + _internal），多一个文件夹
pyinstaller --noconsole --name "ECHWorkers-Client" gui.py

# 5. 完成！可执行文件在 dist/* 或 dist/ECHWorkers-Client/*，还要复制一个“ech-workers.exe”进去就可以执行
```

### 方法二：Nuitka

**特点：

- ✅ 性能更好，启动更快
- ✅ C编译优化
- ❌ 需要整个文件夹
- ❌ 编译时间较长
- ❌ 不支持开机启动

**编译步骤：**

```cmd
# 1. 使用Python 3.11/3.12
python --version  # 确认版本

# 2. 创建虚拟环境
python -m venv env_nuitka

# 3. 激活虚拟环境
env_nuitka\Scripts\activate

# 4. 安装依赖
pip install -r requirements.txt
pip install --upgrade nuitka

# 5. 编译
python -m nuitka --standalone --enable-plugin=pyqt5 --windows-disable-console --output-filename=ECHWorkers-Client.exe --assume-yes-for-downloads gui.py

# 6. 完成！可执行文件在 gui.dist/ECHWorkers-Client.exe (需要整个文件夹)，还要复制一个“ech-workers.exe”进去就可以执行
```

