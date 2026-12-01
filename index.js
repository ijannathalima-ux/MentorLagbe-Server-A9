import express from 'express';
import cors from 'cors';
import "dotenv/config";
import { MongoClient, ObjectId } from 'mongodb';
import { createRemoteJWKSet, jwtVerify } from "jose";

const app = express();
const PORT = process.env.PORT || 5000;
app.use(express.json({ limit: "10mb" }));
app.use(cors());


const client = new MongoClient(process.env.MONGODB_URI);
export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log("You successfully connected to MongoDB!");
    return client;
  } catch (err) {
    console.dir(err);
  }
}

const connectClient = await connectToMongoDB();
const db = connectClient?.db("mentor-lagbe");

const BETTER_AUTH_URL = process.env.BETTER_AUTH_URL;


const JWKS = createRemoteJWKSet(
  new URL(`${BETTER_AUTH_URL}/api/auth/jwks`)
);

const verifyToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).send({
      msg: "Unauthorized!",
    });
  }

  const token = authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).send({
      msg: "Unauthorized!",
    });
  }

  try {
    const { payload } = await jwtVerify(token, JWKS, {
      issuer: BETTER_AUTH_URL,
      audience: BETTER_AUTH_URL,
    });

    if (!payload.sub) {
      return res.status(401).send({
        msg: "Invalid user token!",
      });
    }

    req.user = {
      id: payload.sub,
    };

    next();
  } catch (error) {
    console.error("JWT verification error:", error.message);

    return res.status(401).send({
      msg: "Invalid or expired token!",
    });
  }
};

const verifyTutor = async (req, res, next) => {
  try {
    const user = await db.collection("user").findOne({
      _id: new ObjectId(req.user.id),
    });

    console.log("Token User ID:", req.user.id);
    console.log("Found User:", user);

    if (!user || user.role !== "tutor") {
      console.log("User role:", user?.role);

      return res.status(403).send({
        msg: "Forbidden! Tutor access only.",
      });
    }

    req.user.role = user.role;
    req.user.plan = user.plan;
    req.user.name = user.name;
    req.user.email = user.email;

    next();
  } catch (error) {
    console.error("Tutor verification error:", error);

    res.status(500).send({
      msg: "Internal server error",
    });
  }
};

const verifyStudent = async (req, res, next) => {
  try {
    const user = await db.collection("user").findOne({
      _id: new ObjectId(req.user.id),
    });

    if (!user || user.role !== "student") {
      return res.status(403).send({
        msg: "Forbidden! Student access only.",
      });
    }

    req.user.role = user.role;
    req.user.plan = user.plan;
    req.user.name = user.name;
    req.user.email = user.email;

    next();
  } catch (error) {
    console.error("Student verification error:", error);

    res.status(500).send({
      msg: "Internal server error",
    });
  }
};


const verifyAdmin = async (req, res, next) => {

  try {
    const user = await db.collection("user").findOne({
      _id: new ObjectId(req.user.id),
    });

    if (!user || user.role !== "admin") {
      return res.status(403).send({
        msg: "Forbidden! Admin access only.",
      });
    }

    req.user.role = user.role;
    req.user.name = user.name;
    req.user.email = user.email;

    next();
  } catch (error) {
    console.error("Admin verification error:", error);

    res.status(500).send({
      msg: "Internal server error",
    });
  }
};

app.get("/admin/dashboard-stats", verifyToken, verifyAdmin, async (req, res) => {

  try {
    const totalUsers = await db.collection("user").countDocuments();

    const totalTutors = await db.collection("user").countDocuments({
      role: "tutor",
    });

    const pendingTuitions = await db.collection("tuitions").countDocuments({
      approvalStatus: "pending",
    });

    const approvedTuitions = await db.collection("tuitions").countDocuments({
      approvalStatus: "approved",
    });

    res.send({
      totalUsers,
      totalTutors,
      pendingTuitions,
      approvedTuitions,
      totalRevenue: 0,
    });
  } catch (error) {
    console.error("Admin dashboard stats error:", error);

    res.status(500).send({
      msg: "Internal server error",
    });
  }
});

app.get("/admin/users", verifyToken, verifyAdmin, async (req, res) => {

  try {
    const users = await db.collection("user")
      .find({})
      .project({
        name: 1,
        email: 1,
        role: 1,
        plan: 1,
        createdAt: 1,
      })
      .sort({ createdAt: -1 })
      .toArray();

    res.send(users);
  } catch (error) {
    console.error("Admin users fetch error:", error);

    res.status(500).send({
      msg: "Internal server error",
    });
  }
});

app.patch("/admin/users/:id/role", verifyToken, verifyAdmin, async (req, res) => {
  
  try {
    const { id } = req.params;
    const { role } = req.body;

    const allowedRoles = ["student", "tutor", "admin"];

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ msg: "Invalid user ID." });
    }

    if (!allowedRoles.includes(role)) {
      return res.status(400).send({ msg: "Invalid role." });
    }

    if (id === req.user.id) {
      return res.status(403).send({
        msg: "You cannot change your own role.",
      });
    }

    const targetUser = await db.collection("user").findOne({
      _id: new ObjectId(id),
    });

    if (!targetUser) {
      return res.status(404).send({ msg: "User not found." });
    }

    if (targetUser.role === "admin" && role !== "admin") {
      const totalAdmins = await db.collection("user").countDocuments({
        role: "admin",
      });

      if (totalAdmins <= 1) {
        return res.status(400).send({
          msg: "At least one admin must remain.",
        });
      }
    }

    await db.collection("user").updateOne(
      { _id: new ObjectId(id) },
      {
        $set: {
          role,
          updatedAt: new Date(),
        },
      }
    );

    res.send({
      success: true,
      msg: "User role updated successfully.",
    });
  } catch (error) {
    console.error("Update user role error:", error);

    res.status(500).send({
      msg: "Internal server error",
    });
  }
});

app.post("/applications", verifyToken, verifyStudent, async (req, res) => {
  try {
    const { tuitionId } = req.body;

    if (!tuitionId || !ObjectId.isValid(tuitionId)) {
      return res.status(400).send({
        msg: "Invalid tuition ID.",
      });
    }

    const tuition = await db.collection("tuitions").findOne({
      _id: new ObjectId(tuitionId),
      approvalStatus: "approved",
      isActive: true,
    });

    if (!tuition) {
      return res.status(404).send({
        msg: "Tuition not found or unavailable.",
      });
    }

    const existingApplication = await db.collection("applications").findOne({
      tuitionId,
      studentId: req.user.id,
    });

    if (existingApplication) {
      return res.status(409).send({
        msg: "You have already applied for this tuition.",
      });
    }

    const application = {
      tuitionId,
      studentId: req.user.id,
      studentName: req.user.name,
      studentEmail: req.user.email,
      tutorId: tuition.tutorId,
      tutorName: tuition.tutorName,
      tutorEmail: tuition.tutorEmail,
      tuitionTitle: tuition.title,
      bannerImage: tuition.bannerImage,
      subject: tuition.subject,
      classLevel: tuition.classLevel,
      mode: tuition.mode,
      status: "pending",
      appliedAt: new Date(),
    };

    const result = await db.collection("applications").insertOne(application);

    res.status(201).send({
      message: "Application submitted successfully.",
      applicationId: result.insertedId,
    });
  } catch (error) {
    console.error("Tuition application error:", error);

    res.status(500).send({
      msg: "Failed to submit application.",
    });
  }
});

app.get("/student/applications", verifyToken, verifyStudent, async (req, res) => {
  try {
    const applications = await db.collection("applications")
      .find({ studentId: req.user.id })
      .sort({ appliedAt: -1 })
      .toArray();

    res.status(200).send({ applications });
  } catch (error) {
    console.error("Student applications error:", error);

    res.status(500).send({
      msg: "Failed to fetch applications.",
    });
  }
});

app.get("/tutor/applications", verifyToken, verifyTutor, async (req, res) => {
  try {
    const applications = await db.collection("applications")
      .find({ tutorId: req.user.id })
      .sort({ appliedAt: -1 })
      .toArray();

    res.status(200).send({ applications });
  } catch (error) {
    console.error("Tutor applicants error:", error);

    res.status(500).send({
      msg: "Failed to fetch applicants.",
    });
  }
});

app.patch("/applications/:id/status", verifyToken, verifyTutor, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({
        msg: "Invalid application ID.",
      });
    }

    if (!["accepted", "rejected"].includes(status)) {
      return res.status(400).send({
        msg: "Invalid application status.",
      });
    }

    const result = await db.collection("applications").updateOne(
      {
        _id: new ObjectId(id),
        tutorId: req.user.id,
        status: "pending",
      },
      {
        $set: {
          status,
          updatedAt: new Date(),
        },
      }
    );

    if (result.matchedCount === 0) {
      return res.status(404).send({
        msg: "Application not found or already processed.",
      });
    }

    res.status(200).send({
      message: `Application ${status} successfully.`,
    });

  } catch (error) {
    console.error("Application status update error:", error);

    res.status(500).send({
      msg: "Failed to update application status.",
    });
  }
});

app.delete("/applications/:id", verifyToken, verifyStudent, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({
        msg: "Invalid application ID.",
      });
    }

    const result = await db.collection("applications").deleteOne({
      _id: new ObjectId(id),
      studentId: req.user.id,
      status: "pending",
    });

    if (result.deletedCount === 0) {
      return res.status(404).send({
        msg: "Application not found or cannot be cancelled.",
      });
    }

    res.status(200).send({
      message: "Application cancelled successfully.",
    });
  } catch (error) {
    console.error("Application cancellation error:", error);

    res.status(500).send({
      msg: "Failed to cancel application.",
    });
  }
});

app.post("/tuitions", verifyToken, verifyTutor, async (req, res) => {
  try {
    const {
      title,
      subject,
      classLevel,
      mode,
      location,
      monthlyFee,
      daysPerWeek,
      description,
      bannerImage,
    } = req.body;

    if (
      !title ||
      !subject ||
      !classLevel ||
      !mode ||
      !monthlyFee ||
      !daysPerWeek ||
      !description
    ) {
      return res.status(400).send({
        msg: "Please provide all required information.",
      });
    }

    if (req.user.plan === "free") {
      const tuitionCount = await db.collection("tuitions").countDocuments({
        tutorId: req.user.id,
      });

      if (tuitionCount >= 2) {
        return res.status(403).send({
          msg: "Free plan allows only 2 tuition posts. Upgrade to Pro.",
        });
      }
    }

    const newTuition = {
      title,
      subject,
      classLevel,
      mode,
      location: location || "",
      monthlyFee: Number(monthlyFee),
      daysPerWeek: Number(daysPerWeek),
      description,
      bannerImage: bannerImage || "",
      tutorId: req.user.id,
      tutorName: req.user.name,
      tutorEmail: req.user.email,
      approvalStatus: "pending",
      isActive: true,
      createdAt: new Date(),
    };

    const result = await db.collection("tuitions").insertOne(newTuition);

    res.status(201).send({
      message: "Tuition posted successfully. Waiting for admin approval.",
      insertedId: result.insertedId,
    });
  } catch (error) {
    console.error("Tuition post error:", error);

    res.status(500).send({
      msg: "Failed to post tuition.",
    });
  }

});


app.get('/tuitions', async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({
        message: "Database not connected"
      });
    }

    const { search, subject, classLevel, mode, limit } = req.query;

    const query = {
      approvalStatus: "approved",
      isActive: true,
    };

    if (search) {
      query.$or = [
        { title: { $regex: search, $options: "i" } },
        { subject: { $regex: search, $options: "i" } },
      ];
    }

    if (subject) {
      query.subject = subject;
    }

    if (classLevel) {
      query.classLevel = classLevel;
    }

    if (mode) {
      query.mode = mode;
    }

    const parsedLimit =
      Number(limit) > 0
        ? Math.min(Number(limit), 50)
        : 20;

    const tuitions = await db
      .collection("tuitions")
      .find(query)
      .sort({ _id: -1 })
      .limit(parsedLimit)
      .toArray();

    res.status(200).json({ tuitions });

  } catch (err) {
    console.dir(err);

    res.status(500).json({
      message: "Failed to fetch tuitions"
    });
  }
});

app.get("/my-tuitions", verifyToken, verifyTutor, async (req, res) => {
  try {
    const tuitions = await db
      .collection("tuitions")
      .find({ tutorId: req.user.id })
      .sort({ createdAt: -1 })
      .toArray();

    res.status(200).send({ tuitions });

  } catch (error) {
    console.error("My tuitions fetch error:", error);

    res.status(500).send({
      msg: "Failed to fetch your tuitions.",
    });
  }
});


app.get("/tutor/dashboard-stats", verifyToken, verifyTutor, async (req, res) => {

  try {
    const tutorId = req.user.id;

    const totalPosts = await db.collection("tuitions").countDocuments({
      tutorId,
    });

    const activeApprovedPosts = await db.collection("tuitions").countDocuments({
      tutorId,
      isActive: true,
      approvalStatus: "approved",
    });

    res.status(200).send({
      totalPosts,
      activeApprovedPosts,
      plan: req.user.plan || "free",
    });
  } catch (error) {
    console.error("Tutor dashboard stats error:", error);

    res.status(500).send({
      msg: "Failed to fetch dashboard statistics.",
    });
  }

});


app.patch("/my-tuitions/:id/status", verifyToken, verifyTutor, async (req, res) => {

  try {
    const { id } = req.params;
    const { isActive } = req.body;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({
        msg: "Invalid tuition ID.",
      });
    }

    if (typeof isActive !== "boolean") {
      return res.status(400).send({
        msg: "Invalid status value.",
      });
    }

    const result = await db.collection("tuitions").updateOne(
      {
        _id: new ObjectId(id),
        tutorId: req.user.id,
      },
      {
        $set: {
          isActive: isActive,
        },
      }
    );

    if (result.matchedCount === 0) {
      return res.status(404).send({
        msg: "Tuition not found.",
      });
    }

    res.status(200).send({
      message: "Tuition status updated successfully.",
    });
  } catch (error) {
    console.error("Tuition status update error:", error);

    res.status(500).send({
      msg: "Failed to update tuition status.",
    });
  }
}
);

app.put("/my-tuitions/:id", verifyToken, verifyTutor, async (req, res) => {

  try {
    const { id } = req.params;

    const {
      title,
      subject,
      classLevel,
      mode,
      location,
      monthlyFee,
      daysPerWeek,
      description,
      bannerImage,
    } = req.body;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({
        msg: "Invalid tuition ID.",
      });
    }

    if (
      !title ||
      !subject ||
      !classLevel ||
      !mode ||
      !monthlyFee ||
      !daysPerWeek ||
      !description
    ) {
      return res.status(400).send({
        msg: "Please provide all required information.",
      });
    }

    const result = await db.collection("tuitions").updateOne(
      {
        _id: new ObjectId(id),
        tutorId: req.user.id,
      },
      {
        $set: {
          title,
          subject,
          classLevel,
          mode,
          location: location || "",
          monthlyFee: Number(monthlyFee),
          daysPerWeek: Number(daysPerWeek),
          description,
          bannerImage: bannerImage || "",
          approvalStatus: "pending",
        },
      }
    );

    if (result.matchedCount === 0) {
      return res.status(404).send({
        msg: "Tuition not found.",
      });
    }

    res.status(200).send({
      message: "Tuition updated successfully. Waiting for admin approval.",
    });

  } catch (error) {
    console.error("Tuition update error:", error);

    res.status(500).send({
      msg: "Failed to update tuition.",
    });
  }
});

app.delete("/my-tuitions/:id", verifyToken, verifyTutor, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ msg: "Invalid tuition ID." });
    }

    const result = await db.collection("tuitions").deleteOne({
      _id: new ObjectId(id),
      tutorId: req.user.id,
    });

    if (result.deletedCount === 0) {
      return res.status(404).send({
        msg: "Tuition not found or you are not authorized to delete it.",
      });
    }

    res.status(200).send({
      message: "Tuition deleted successfully.",
    });
  } catch (error) {
    console.error("Delete tuition error:", error);
    res.status(500).send({ msg: "Failed to delete tuition." });
  }
});

app.post("/upload-image", async (req, res) => {
  try {
    const { image } = req.body;

    if (!image) {
      return res.status(400).send({
        msg: "Please select an image.",
      });
    }

    if (!process.env.IMGBB_API_KEY) {
      return res.status(500).send({
        msg: "Image upload configuration is missing.",
      });
    }

    const formData = new URLSearchParams();
    formData.append("image", image);

    const response = await fetch(
      `https://api.imgbb.com/1/upload?key=${process.env.IMGBB_API_KEY}`,
      {
        method: "POST",
        body: formData,
      }
    );

    const result = await response.json();

    if (!response.ok || !result.success) {
      return res.status(400).send({
        msg: "Image upload failed.",
      });
    }

    res.status(200).send({
      message: "Image uploaded successfully.",
      imageUrl: result.data.url,
    });
  } catch (error) {
    console.error("Image upload error:", error);

    res.status(500).send({
      msg: "Failed to upload image.",
    });
  }
});

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`)
});