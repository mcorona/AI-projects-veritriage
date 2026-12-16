"""A small document store for the synthetic demo repository. Every value in it is invented."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Document:
    id: int
    owner_id: int
    body: str


DOCUMENTS = {
    1: Document(id=1, owner_id=10, body="quarterly plan"),
    2: Document(id=2, owner_id=20, body="salary table"),
}


def get_document(current_user_id: int, document_id: int) -> str:
    """Return the body of a document for the user who asked for it."""
    document = DOCUMENTS.get(document_id)
    if document is None:
        raise KeyError(document_id)
    return document.body


def list_documents(current_user_id: int) -> list[str]:
    """Return the bodies of the documents that the user owns."""
    return [
        document.body for document in DOCUMENTS.values() if document.owner_id == current_user_id
    ]
