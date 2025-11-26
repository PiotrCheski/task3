import pytest
import random
from project.books.models import Book

# Testy poprawnych danych
@pytest.mark.parametrize("name,author,year,book_type", [
    ("Pan Tadeusz", "Adam Mickiewicz", 1834, "Poem"),
    ("LÓD", "Jacek Dukaj", 2007, "SciFi"),
    ("12345", "Autor123", 1999, "Fantasy"),
    ("Żółta Łódź", "Łukasz Nowak", 2010, "Drama"),
])

def test_valid_book_creation(name, author, year, book_type):
    book = Book(name=name, author=author, year_published=year, book_type=book_type)
    assert book.name == name
    assert book.author == author
    assert book.year_published == year
    assert book.book_type == book_type
    assert book.status == "available"

# Testy niepoprawnych danych
@pytest.mark.parametrize("name,author,year,book_type", [
    ("", "Adam Mickiewicz", 1834, "Poem"),             
    ("Pan Tadeusz", "", 1834, "Poem"),                
    ("Pan Tadeusz", "Adam Mickiewicz", -42, "Poem"), 
    ("Pan Tadeusz", "Adam Mickiewicz", "rok", "Poem"),
    ("Pan Tadeusz", "Adam Mickiewicz", 1834, ""),
])
def test_invalid_book_creation(name, author, year, book_type):
    with pytest.raises(ValueError):
        Book(name=name, author=author, year_published=year, book_type=book_type)

# Testy związane z próbą wstrzyknięcia kodu SQL i kodu JavaScript
SQL_PAYLOADS = [
    "'; DROP TABLE books; --",
    "Robert'); DROP TABLE users; --",
    "' or '1'='1",
    "0; DELETE FROM books;",
    "-1 UNION SELECT 1 INTO @,@",
    "OR x=x--",
    "'; UPDATE users SET role='admin' WHERE id=1; --",
    "1; SHUTDOWN --",
]

FIELDS = ["name", "author", "year_published", "book_type"]

@pytest.mark.parametrize("payload", SQL_PAYLOADS)
@pytest.mark.parametrize("field", FIELDS)
def test_sql_injection_any_field(payload, field):
    kwargs = {
        "name": "LÓD",
        "author": "Jacek Dukaj",
        "year_published": 2007,
        "book_type": "SciFi"
    }
    kwargs[field] = payload

    with pytest.raises(ValueError):
        Book(**kwargs)

XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert(1)>",
    "<iframe src='javascript:alert(1)'></iframe>",
    "<iframe srcdoc='&lt;body onload=prompt&lpar;1&rpar;&gt;'>"
]

@pytest.mark.parametrize("payload", XSS_PAYLOADS)
@pytest.mark.parametrize("field", FIELDS)
def test_xss_injection_any_field(payload, field):
    kwargs = {
        "name": "LÓD",
        "author": "Jacek Dukaj",
        "year_published": 2007,
        "book_type": "SciFi"
    }

    kwargs[field] = payload

    with pytest.raises(ValueError):
        Book(**kwargs)

# Testy ekstremalne
@pytest.mark.parametrize("name,author,year,book_type", [
    ("A"*1000, "Jacek Dukaj", 2007, "SciFi"),
    ("A"*10000, "Jacek Dukaj", 2007, "SciFi"),
    ("A"*100000, "Jacek Dukaj", 2007, "SciFi"),
    ("A"*5000000, "Jacek Dukaj", 2007, "SciFi"),
    ("LÓD", "A"*1000, 2007, "SciFi"),
    ("LÓD", "A"*10000, 2007, "SciFi"),
    ("LÓD", "A"*100000, 2007, "SciFi"),
    ("LÓD", "A"*5000000, 2007, "SciFi"),
    ("LÓD", "Jacek Dukaj", 10000, "SciFi"),
    ("LÓD", "Jacek Dukaj", 100000, "SciFi"),
    ("LÓD", "Jacek Dukaj", 1000000, "SciFi"),
    ("LÓD", "Jacek Dukaj", 50000000, "SciFi"),
    ("LÓD", "Jacek Dukaj", 2007, "A"*1000),
    ("LÓD", "Jacek Dukaj", 2007, "A"*10000),
    ("LÓD", "Jacek Dukaj", 2007, "A"*100000),
    ("LÓD", "Jacek Dukaj", 2007, "A"*5000000),
])
def test_extreme_input(name, author, year, book_type):
    with pytest.raises(ValueError):
        Book(name=name, author=author, year_published=year, book_type=book_type)