
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const { MongoClient, ObjectId } = require("mongodb");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const crypto = require("crypto");

const app = express();

app.use(express.json());
app.use(cors());

const client = new MongoClient("mongodb://localhost:27017/");

let usersCollection;
let revisionCollection;
let refreshTokensCollection;

// ---------------- AUTHENTICATION ----------------

async function authMiddleware(req, res, next) {
    const header = req.get("Authorization");

    if (!header || !header.startsWith("Bearer ")) {
        return res.status(401).json({
            message: "Unauthorized!"
        });
    }

    const token = header.slice(7);

    let decoded;

    try {
        decoded = jwt.verify(
            token,
            process.env.JWT_SECRET
        );
    } catch (err) {
        return res.status(401).json({
            message: "Invalid or expired token!"
        });
    }

    // Validate the user ID from the verified token.
    if (!ObjectId.isValid(decoded.sub)) {
        return res.status(401).json({
            message: "Invalid token identity!"
        });
    }

    try {
        // Load the current account and role from MongoDB.
        const user = await usersCollection.findOne({
            _id: new ObjectId(decoded.sub)
        });

        if (!user) {
            return res.status(401).json({
                message: "User no longer exists!"
            });
        }

        // token verification

        const tokenVer = user.tokenVersion;

        if (!Number.isInteger(decoded.tokenVersion)) {
        return res.status(401).json({
        message: "Invalid token!"
    });
}

        if (tokenVer !== decoded.tokenVersion) {
        return res.status(401).json({
        message: "Invalid or expired token!"
    });
}

        // Attach trusted, current account information.
        req.user = {
            id: user._id.toString(),
            name: user.name,
            email: user.email,
            role: user.role
        };

        next();

    } catch (err) {
        console.error(err);

        return res.status(500).json({
            message: "Internal server error!"
        });
    }
}

// ---------------- AUTHORIZATION ----------------

function authorizeRoles(...roles) {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({
                message: "Unauthorized!"
            });
        }

        if (!roles.includes(req.user.role)) {
            return res.status(403).json({
                message: "Forbidden!"
            });
        }

        next();
    };
}

// ---- REGISTRATION ----

app.post("/register", async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (
            typeof name !== "string" ||
            !name.trim() ||
            typeof email !== "string" ||
            !email.trim() ||
            typeof password !== "string" ||
            password.length < 8
        ) {
            return res.status(400).json({
                message: "Invalid inputs! Password must be at least 8 characters."
            });
        }

        const normalizedEmail = email.trim().toLowerCase();

        const existingUser = await usersCollection.findOne({
            email: normalizedEmail
        });

        if (existingUser) {
            return res.status(409).json({
                message: "Email already exists!"
            });
        }

        const passwordHash = await bcrypt.hash(password, 10);

        const result = await usersCollection.insertOne({
    name: name.trim(),
    email: normalizedEmail,
    passwordHash,
    role: "user",
    tokenVersion: 0
});

        return res.status(201).json({
            message: "User successfully registered!",
            user: {
                id: result.insertedId,
                name: name.trim(),
                email: normalizedEmail,
                
            }
        });

    } catch (err) {
        console.error(err);

        return res.status(500).json({
            message: "Internal server error!"
        });
    }
});

// ---------------- LOGIN ----------------

app.post("/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (
            typeof email !== "string" ||
            typeof password !== "string" || !email.trim() || !password.trim()
        ) {
            return res.status(400).json({
                message: "Email and password are required!"
            });
        }

        const user = await usersCollection.findOne({
            email: email.trim().toLowerCase()
        });

        // Use the same message for both cases.
        if (!user) {
            return res.status(401).json({
                message: "Invalid credentials!"
            });
        }

        const passwordMatches = await bcrypt.compare(
            password,
            user.passwordHash
        );

        if (!passwordMatches) {
            return res.status(401).json({
                message: "Invalid credentials!"
            });
        }

        const token = jwt.sign(
            {
                sub: user._id.toString(),
                tokenVersion: user.tokenVersion
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "1h"
            }
        );

             const accessToken = jwt.sign({
            sub: user._id.toString(),
            tokenVersion: user.tokenVersion,
            type: "access"
        },
        process.env.ACCESS_TOKEN_SECRET,{
            expiresIn: "15m"
        }
    );

    const refreshToken = jwt.sign({
        sub: user._id.toString(),
        tokenVersion: user.tokenVersion,
        type: "refresh"
    },
        process.env.REFRESH_TOKEN_SECRET,{
            expiresIn: "168h"
        });

        // ---- RefreshToken Hash ----

        const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");

        // ---- Storing RefreshToken in Database ----

        await refreshTokensCollection.insertOne({
            userId: user._id,
            tokenHash: refreshTokenHash,
            expiresAt: new Date(Date.now() + 7*24*60*60*1000),
            createdAt: new Date()
        });

        return res.status(200).json({
            message: "Login successful!",
            token,
            accessToken,
            refreshToken,
            user: {
                id: user._id.toString(),
                name: user.name,
                email: user.email,
                role: user.role
            }
        });

    } catch (err) {
        console.error(err);

        return res.status(500).json({
            message: "Internal server error!"
        });
    }
});

// ---------------- GET CURRENT PROFILE ----------------

app.get("/profile", authMiddleware, (req, res) => {
    return res.status(200).json({
        user: req.user
    });
});

// ---- GET LOGGED-IN USER ----

app.get("/users/me", authMiddleware, async(req,res) => {

    try{

        const id = req.user.id; //as authenticated by authMiddleware, not from the url

        const result = await usersCollection.findOne({_id: new ObjectId(id)}, {projection: {passwordHash:0}}); //findOne returns a document or null

        if (!result) return res.status(404).json({message: "User not found!"});

        return res.status(200).json({user: result});
    }
    catch (err) {
        console.error(err);

        return res.status(500).json({
            message: "Internal server error!"
        });
    }
})

// ---- LET LOGGED-IN USER UPDATE THEIR NAME ----

app.patch("/users/me", authMiddleware, async(req,res) => {

 try{
   const newName = req.body.name;

   if (typeof(newName) != "string" || !newName.trim()) return res.status(400).json({message: "Invalid Name!"});

  const id = req.user.id;

  const update = await usersCollection.updateOne({_id: new ObjectId(id)}, {$set: {name: newName.trim()}});

  if (update.matchedCount === 0) return res.status(404).json({message: "User not found!"});

  const updatedUser = await usersCollection.findOne({_id: new ObjectId(id)},{
                projection: {
                    passwordHash: 0
                }
            });

  return res.status(200).json({message: "Name updated successfully!", user: updatedUser});
 }
  catch (err) {
        console.error(err);

        return res.status(500).json({
            message: "Internal server error!"
        });
    }

})

// ---- UPDATE PASSWORD ----

app.patch("/users/me/password", authMiddleware, async(req,res)=> {

    try{

    const { password, newPassword } = req.body;
    const id = req.user.id;

    if (typeof password != "string" || typeof newPassword != "string" || !password.trim() || !newPassword.trim() || newPassword.length < 8) 
        return res.status(400).json({message: "Invalid password!"});

    const user = await usersCollection.findOne({_id: new ObjectId(id)});

    if (!user) return res.status(404).json({message: "User not found!"});

    const verified = await bcrypt.compare(password, user.passwordHash);

    if (!verified) return res.status(401).json("Invalid credentials!");

    const hash = await bcrypt.hash(newPassword, 10);

    const update = await usersCollection.updateOne({ _id: new ObjectId(id)}, {$set: {passwordHash: hash}, $inc: {tokenVersion: 1}});

    return res.status(200).json({message: "Password updated successfully!"});

    }catch (err) {
        console.error(err);

        return res.status(500).json({
            message: "Internal server error!"
        });
    }

})

// ---------------- UPDATE OWN NAME ----------------

// app.patch("/users/me", authMiddleware, async (req, res) => {
//     try {
//         const { name } = req.body;

//         if (
//             typeof name !== "string" ||
//             name.trim().length === 0
//         ) {
//             return res.status(400).json({
//                 message: "Name is required!"
//             });
//         }

//         const result = await usersCollection.updateOne(
//             {
//                 _id: new ObjectId(req.user.id)
//             },
//             {
//                 $set: {
//                     name: name.trim()
//                 }
//             }
//         );

//         if (result.matchedCount === 0) {
//             return res.status(404).json({
//                 message: "User not found!"
//             });
//         }

//         return res.status(200).json({
//             message: "Name updated successfully!"
//         });

//     } catch (err) {
//         console.error(err);

//         return res.status(500).json({
//             message: "Internal server error!"
//         });
//     }
// });

// ---------------- USER DELETES OWN ACCOUNT ----------------

app.delete("/users/me", authMiddleware, async (req, res) => {
    try {
        const userId = req.user.id;

        const result = await usersCollection.deleteOne({
            _id: new ObjectId(userId)
        });

        if (result.deletedCount === 0) {
            return res.status(404).json({
                message: "User not found!"
            });
        }

        // Optional cleanup: delete this user's revision records.
        await revisionCollection.deleteMany({
            user_id: userId
        });

        return res.status(200).json({
            message: "Account deleted successfully!"
        });

    } catch (err) {
        console.error(err);

        return res.status(500).json({
            message: "Internal server error!"
        });
    }
});

// ---------------- ADMIN DELETES A USER ----------------

app.delete(
    "/users/:id",
    authMiddleware,
    authorizeRoles("admin"),
    async (req, res) => {
        try {
            const id = req.params.id;

            if (!ObjectId.isValid(id)) {
                return res.status(400).json({
                    message: "Invalid user ID!"
                });
            }

            const userId = new ObjectId(id);

            const result = await usersCollection.deleteOne({
                _id: userId
            });

            if (result.deletedCount === 0) {
                return res.status(404).json({
                    message: "User not found!"
                });
            }

            await revisionCollection.deleteMany({
                user_id: id
            });

            return res.status(200).json({
                message: "User deleted successfully!",
                id
            });

        } catch (err) {
            console.error(err);

            return res.status(500).json({
                message: "Internal server error!"
            });
        }
    }
);

// ---------------- GET USERS: PAGINATION / SORTING ----------------
// Admin-only endpoint.

app.get(
    "/users",
    authMiddleware,
    authorizeRoles("admin"),
    async (req, res) => {
        try {
            const page = Number(req.query.page ?? 1);
            const limit = Number(req.query.limit ?? 10);
            const minAge = Number(req.query.minAge ?? 18);

            if (
                !Number.isInteger(page) ||
                !Number.isInteger(limit) ||
                !Number.isInteger(minAge) ||
                page < 1 ||
                limit < 1 ||
                limit > 100 ||
                minAge < 0
            ) {
                return res.status(400).json({
                    message: "Invalid input!"
                });
            }

            const skip = (page - 1) * limit;

            const users = await usersCollection
                .find({
                    age: {
                        $gte: minAge
                    }
                })
                .sort({
                    age: -1,
                    _id: 1
                })
                .skip(skip)
                .limit(limit)
                .toArray();

            return res.status(200).json({
                page,
                limit,
                minAge,
                users
            });

        } catch (err) {
            console.error(err);

            return res.status(500).json({
                message: "Internal server error!"
            });
        }
    }
);

// ---------------- GET OWN REVISION RECORDS ----------------

app.get("/revision", authMiddleware, async (req, res) => {
    try {
        const page = Number(req.query.page ?? 1);
        const limit = Number(req.query.limit ?? 10);
        const minAge = Number(req.query.minAge ?? 18);

        if (
            !Number.isInteger(page) ||
            !Number.isInteger(limit) ||
            !Number.isInteger(minAge) ||
            page < 1 ||
            limit < 1 ||
            limit > 100 ||
            minAge < 0
        ) {
            return res.status(400).json({
                message: "Invalid input!"
            });
        }

        const skip = (page - 1) * limit;

        const records = await revisionCollection
            .find({
                user_id: req.user.id,
                age: {
                    $gte: minAge
                }
            })
            .sort({
                age: -1,
                _id: 1
            })
            .skip(skip)
            .limit(limit)
            .toArray();

        return res.status(200).json({
            page,
            limit,
            minAge,
            records
        });

    } catch (err) {
        console.error(err);

        return res.status(500).json({
            message: "Internal server error!"
        });
    }
});

// ---------------- START SERVER ----------------

async function startServer() {
    if (!process.env.JWT_SECRET) {
        throw new Error("JWT_SECRET is missing from environment!");
    }

    await client.connect();

    console.log("MongoDB Connected!");

    const db = client.db("revision");

    usersCollection = db.collection("users");
    revisionCollection = db.collection("revision");
    refreshTokensCollection = db.collection("refreshTokens");

    app.listen(process.env.PORT || 3000, () => {
        console.log(
            `Server running on port ${process.env.PORT || 3000}`
        );
    });
}

startServer().catch(console.error);



