
import pandas as pd
import joblib
from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# Paths are relative to this script's folder (backend/ml/), not the folder it is run from.
SCRIPT_DIR = Path(__file__).resolve().parent
DATA_PATH = SCRIPT_DIR.parents[1] / "data" / "processed" / "cleaned_emails.csv"
MODEL_DIR = SCRIPT_DIR / "models"


def main():
    # 1. Load cleaned dataset
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(DATA_PATH)

    X = df["body"].astype(str)
    y = df["label"].astype(int)

    print("Dataset loaded:", len(df))
    print("\nClass distribution:")
    print(y.value_counts())

    # 2. Split before fitting TF-IDF
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("\nTraining samples:", len(X_train))
    print("Testing samples:", len(X_test))

    # 3. Build model pipeline
    model = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                lowercase=True,
                stop_words="english",
                max_features=100000,
                ngram_range=(1, 2),
                sublinear_tf=True
            )
        ),
        (
            "classifier",
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced"
            )
        )
    ])

    # 4. Train
    print("\nTraining model...")
    model.fit(X_train, y_train)

    # 5. Evaluate
    predictions = model.predict(X_test)

    print("\nAccuracy:", accuracy_score(y_test, predictions))

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            target_names=["Safe", "Phishing/Spam/Scam"]
        )
    )

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    # 6. Save model
    model_path = MODEL_DIR / "email_classifier.joblib"
    joblib.dump(model, model_path)

    print("\nModel saved:", model_path)


if __name__ == "__main__":
    main()
