from datetime import date, timedelta
from pathlib import Path
import random

import pandas as pd


def build_demo_excels() -> None:
    base = Path("demo_excels")
    base.mkdir(exist_ok=True)

    random.seed(42)

    regions = ["华东", "华北", "华南", "西南", "华中"]
    channels = ["线上", "线下", "经销", "私域"]
    products = ["基础版", "专业版", "企业版", "教育版"]
    statuses = ["新客", "活跃", "沉默", "流失预警"]
    warehouses = ["上海仓", "北京仓", "广州仓", "成都仓"]

    start = date(2026, 1, 1)
    rows = []
    for i in range(30):
        rows.append(
            {
                "日期": start + timedelta(days=i),
                "地区": random.choice(regions),
                "渠道": random.choice(channels),
                "产品线": random.choice(products),
                "订单数": random.randint(40, 220),
                "销售额": random.randint(8000, 50000),
                "退款额": random.randint(0, 4000),
            }
        )
    clean_sales = pd.DataFrame(rows)
    clean_sales.to_excel(base / "01_sales_clean.xlsx", index=False)

    noisy = clean_sales.head(18).copy()
    noisy["销售额"] = noisy["销售额"].astype(object)
    noisy["退款额"] = noisy["退款额"].astype(object)
    noisy.loc[2, "销售额"] = None
    noisy.loc[4, "渠道"] = None
    noisy.loc[6, "订单数"] = None
    noisy.loc[8, "销售额"] = "12,800"
    noisy.loc[10, "退款额"] = "300"
    noisy.loc[12, "地区"] = "  华东  "
    noisy = pd.concat([noisy, noisy.iloc[[3]]], ignore_index=True)
    noisy = pd.concat([noisy, noisy.iloc[[7]]], ignore_index=True)
    noisy.to_excel(base / "02_sales_dirty_for_cleaning.xlsx", index=False)

    customers = []
    for i in range(1, 41):
        customers.append(
            {
                "客户ID": f"CUST{i:04d}",
                "客户等级": random.choice(["A", "B", "C", "VIP"]),
                "客户状态": random.choice(statuses),
                "所在地区": random.choice(regions),
                "累计消费": random.randint(1000, 80000),
                "最近30天登录次数": random.randint(0, 35),
            }
        )
    customer_df = pd.DataFrame(customers)
    customer_df.to_excel(base / "03_customer_segments.xlsx", index=False)

    inventory = []
    for i in range(1, 21):
        stock = random.randint(20, 500)
        sales_7d = random.randint(5, 180)
        inventory.append(
            {
                "SKU": f"SKU{i:03d}",
                "仓库": random.choice(warehouses),
                "分类": random.choice(["配件", "主机", "耗材", "套装"]),
                "当前库存": stock,
                "近7天销量": sales_7d,
                "安全库存": random.randint(30, 120),
                "是否需补货": "是" if stock < 80 or sales_7d > stock * 0.6 else "否",
            }
        )
    inventory_df = pd.DataFrame(inventory)
    inventory_df.to_excel(base / "04_inventory_restock.xlsx", index=False)

    summary = clean_sales.groupby("地区", as_index=False)[["订单数", "销售额", "退款额"]].sum()
    channel_summary = clean_sales.groupby("渠道", as_index=False)[["订单数", "销售额"]].sum()
    with pd.ExcelWriter(base / "05_multi_sheet_demo.xlsx", engine="openpyxl") as writer:
        clean_sales.to_excel(writer, sheet_name="原始销售", index=False)
        summary.to_excel(writer, sheet_name="地区汇总", index=False)
        channel_summary.to_excel(writer, sheet_name="渠道汇总", index=False)

    print("created:")
    for path in sorted(base.glob("*.xlsx")):
        print(path.name)


if __name__ == "__main__":
    build_demo_excels()
