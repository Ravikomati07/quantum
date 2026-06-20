from backend.feature_extractor import UniversalFeatureExtractor

extractor = UniversalFeatureExtractor()

features = extractor.extract(
    r"C:\Windows\System32\notepad.exe"
)
print()

print("=" * 60)

print("FEATURES")

print("=" * 60)

for key, value in features.items():

    print(f"{key:20} : {value}")