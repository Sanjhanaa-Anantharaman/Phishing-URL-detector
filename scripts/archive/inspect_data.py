import pandas as pd

for name in [
    "phishtank",
    "openphish",
    "tranco"
]:
    df = pd.read_csv(
        f"data/interim/{name}_formatted.csv"
    )

    print(f"\n{name.upper()}")
    print("Shape:", df.shape)
    print(df.head(3))
    print(df.dtypes)