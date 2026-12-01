# C++ 速查与 STL 入门（算法题用）

> 10 分钟捡起来，不需要看视频，照着敲就行。
> 你已经会的东西（指针、内存模型——CTF 方向积累的）算法题不考，忘掉不用可惜。

---

## 一、最小骨架：每个 C++ 文件长这样

```cpp
#include <iostream>        // 输入输出
#include <vector>           // vector 容器
#include <string>           // string
using namespace std;        // 省得写 std::cout / std::vector

int main() {
    // 你的代码写在这里
    return 0;
}
```

## 二、变量声明 & 基本类型

```cpp
int a = 10;                 // 整数
long long b = 1e18;         // 大整数（题目的数据范围超过 10^9 时用）
double c = 3.14;            // 浮点数
char d = 'A';               // 单个字符
string s = "hello";         // 字符串
bool flag = true;           // 布尔值
```

## 三、输入输出

```cpp
int x;
cin >> x;                                      // 从键盘读一个数
cout << "结果是 " << x << endl;                  // 输出，endl 换行
```

力扣不用写输入输出（题目把参数传进函数了），但洛谷需要。

## 四、条件判断

```cpp
if (x > 0) {
    cout << "正数";
} else if (x == 0) {
    cout << "零";
} else {
    cout << "负数";
}
```

## 五、循环（三种）

```cpp
// for：你知道循环次数
for (int i = 0; i < 10; i++) {
    cout << i << " ";
}

// while：你不知道循环次数，只知道条件
while (x > 0) {
    x /= 2;
}

// range-based for：遍历容器 — 算法题最常用！
vector<int> nums = {1, 2, 3, 4, 5};
for (int num : nums) {                    // 遍历值（拷贝）
    cout << num << " ";
}
for (int& num : nums) {                   // 遍历值（引用，可修改）
    num *= 2;
}
```

## 六、数组 vs vector

```cpp
// C 风格数组（固定大小，不常用）
int arr[5] = {1, 2, 3, 4, 5};

// vector（动态数组，算法题的主力）
vector<int> v;                    // 空 vector
vector<int> v2(10);               // 10 个 0
vector<int> v3(10, -1);           // 10 个 -1
vector<int> v4 = {1, 2, 3};       // 初始化列表

v.push_back(99);                  // 末尾追加
v.pop_back();                     // 末尾删除
int x = v[2];                      // 按下标访问
int n = v.size();                 // 长度
sort(v.begin(), v.end());         // 排序
reverse(v.begin(), v.end());      // 反转
```

## 七、函数

```cpp
// 值传递（拷贝一份，不修改原值）
int add(int a, int b) {
    return a + b;
}

// 引用传递（不拷贝，可修改原值）—— 大对象用这个省内存
void modify(vector<int>& nums) {
    nums[0] = 999;
}

// 力扣题目给的函数签名（就是你见过的这种）
vector<int> twoSum(vector<int>& nums, int target) {
    // 你的代码
    return {};
}
```

## 八、这 5 个东西写跑通，就够开始做 STL 微练习了

把下面的代码完整写进一个 `test.cpp` 文件，编译运行：

```cpp
#include <iostream>
#include <vector>
#include <string>
#include <algorithm>
using namespace std;

int main() {
    // 1. 创建 vector 并排序
    vector<int> v = {3, 1, 4, 1, 5, 9, 2, 6};
    sort(v.begin(), v.end());

    // 2. 遍历输出
    for (int num : v) {
        cout << num << " ";
    }
    cout << endl;

    // 3. 创建一个哈希表（unordered_map）
    // 等等，unordered_map 需要单独 #include
    // 先不管，vector 跑通就够

    return 0;
}
```

保存后在终端里：

```bash
g++ test.cpp -o test && ./test
```

输出 `1 1 2 3 4 5 6 9` 就是跑通了。

---

## 九、接下来：STL 微练习

上一步跑通后，打开 [刷题策略与C++学习方法.md](./刷题策略与C++学习方法.md) 里的"20个微练习"，今天做 **前 5 个**：

1. vector 创建、追加、排序、遍历
2. 二维 vector 初始化
3. unordered_map 计数模式
4. unordered_map 查找 + 插入
5. unordered_map 遍历

`unordered_map` 需要额外这个头文件：

```cpp
#include <unordered_map>
```

**敲一行一行过，不要全复制。** 重点是手指记住这 5 个的写法。敲完这 5 个，两数之和那道题的代码你就能写出来了。
