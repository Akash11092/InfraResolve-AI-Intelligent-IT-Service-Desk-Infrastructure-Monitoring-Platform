
import threading

from pathlib import Path

import numpy as np

from sentence_transformers import SentenceTransformer


ROOT = Path(__file__).resolve().parent.parent

KNOWLEDGE_DIR = ROOT / "knowledge_base"

MODEL_NAME = "all-MiniLM-L6-v2"

LOCK = threading.RLock()

MODEL = None

DOCUMENTS = []

EMBEDDINGS = None


def get_model():

    global MODEL

    with LOCK:

        if MODEL is None:

            MODEL = SentenceTransformer(
                MODEL_NAME,
                device="cpu"
            )

        return MODEL


def load_documents():

    documents = []

    KNOWLEDGE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    for path in sorted(
        KNOWLEDGE_DIR.glob("*.txt")
    ):

        content = path.read_text(
            encoding="utf-8"
        )

        sections = content.split("\n---\n")

        for index, section in enumerate(sections):

            section = section.strip()

            if not section:

                continue

            title = path.stem

            category = "general"

            for line in section.splitlines():

                if line.startswith("TITLE:"):

                    title = line.split(
                        ":", 1
                    )[1].strip()

                elif line.startswith("CATEGORY:"):

                    category = line.split(
                        ":", 1
                    )[1].strip()

            documents.append({

                "id": f"{path.name}:{index + 1}",

                "source": path.name,

                "title": title,

                "category": category,

                "content": section
            })

    return documents


def rebuild_index():

    global DOCUMENTS
    global EMBEDDINGS

    with LOCK:

        documents = load_documents()

        if not documents:

            DOCUMENTS = []
            EMBEDDINGS = None

            return {
                "documents": 0,
                "message": "Knowledge base is empty"
            }

        model = get_model()

        vectors = model.encode(

            [
                document["content"]
                for document in documents
            ],

            normalize_embeddings=True,

            convert_to_numpy=True,

            show_progress_bar=False
        )

        DOCUMENTS = documents

        EMBEDDINGS = vectors

        return {

            "documents": len(DOCUMENTS),

            "embedding_dimensions":
                int(vectors.shape[1]),

            "model": MODEL_NAME,

            "message": "Knowledge index rebuilt"
        }


def retrieve(query, top_k=3):

    query = query.strip()

    if not query:

        return []

    with LOCK:

        if EMBEDDINGS is None:

            rebuild_index()

        if not DOCUMENTS:

            return []

        model = get_model()

        query_vector = model.encode(

            query,

            normalize_embeddings=True,

            convert_to_numpy=True,

            show_progress_bar=False
        )

        scores = np.dot(
            EMBEDDINGS,
            query_vector
        )

        indices = np.argsort(scores)[::-1]

        results = []

        for index in indices[:top_k]:

            document = DOCUMENTS[int(index)]

            results.append({

                **document,

                "similarity": round(
                    float(scores[index]), 4
                )
            })

        return results


def index_status():

    with LOCK:

        return {

            "model": MODEL_NAME,

            "loaded": MODEL is not None,

            "indexed_documents": len(DOCUMENTS),

            "knowledge_files": [
                path.name

                for path in sorted(
                    KNOWLEDGE_DIR.glob("*.txt")
                )
            ]
        }
